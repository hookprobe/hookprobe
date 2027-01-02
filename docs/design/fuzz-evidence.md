# Fuzz evidence — SEC-02 (2026-11-10)

`tools/fuzz/run.sh 300`: coverage-guided libFuzzer (cargo-fuzz 0.13.2, nightly 2026-07-17), 300 s per target. All targets compile the SAME source files the device runs:

- `hal`: POLICY.TXT, WAN.TXT, frame facts / VLAN, SDIO glom, A/B slot derivation.
- `boot-abi`: the signed-image / OTA verifier header (`payload_header`).
- Kernel crate via `tools/fuzz/heqk-kernel` (`#[path]` to `os/kernel/kernel/src/*.rs`):
  - `http_req`: Mission Control request parser, query string and form bodies — every POST including uploads.
  - `dns_wire`: names with compression pointers, client queries.
  - `tls_hello`: ClientHello → JA4 / SNI.
  - `frame_meta`: the IDS frame classifier.

These parsers were moved verbatim into pure modules (`httpreq.rs`, `dnswire.rs`, `tlshello.rs`) that the original modules re-export. If a parser grows a kernel dependency, the harness build fails.

Fixed-layout, MAC/digest-verified-before-decode stores (owner-journal record, artifact manifest) stay with the in-kernel fixed-seed `[P-fuzz]`. Their decoders read constant offsets and clamp lengths.

```
  ok   policy: Done 4123749 runs
  ok   wan_cfg: Done 8916570 runs
  ok   frame_facts: Done 31191489 runs
  ok   glom: Done 27379792 runs
  ok   abslot: Done 29862048 runs
  ok   payload_header: Done 1625553 runs
  ok   http_req: Done 6240099 runs
  ok   dns_wire: Done 20582424 runs
  ok   tls_hello: Done 10121668 runs
  ok   frame_meta: Done 32999807 runs
FUZZ: PASS (300s per target)
```

## A9 — owner-journal replay (2026-11-12)

`tools/fuzz/heqk-kernel` target `owner_journal` compiles `ownerjournal.rs` (with `rpmb.rs` and `alerthook.rs`, the
types and record decoder its replay calls) from the device sources. `src/devpolicy.rs` is a host stand-in used only
so the journal's self-test compiles; the self-test is not run.

- Mode 0, raw sectors (someone with the card in a reader): the MAC gate refuses; no rule is applied without a valid
  chain (asserted).
- Mode 1, a valid MAC chain over fuzzed record bodies (the harness holds the unit key, as the kernel does): every
  kind / op / length / target / reason reaches `apply` and the alert-hook decoder.
- After each replay: accessors do not panic, the rule / artifact / label tables stay bounded, a second replay of the
  same bytes gives the same state, and an accepted append on top survives the next replay.

The form bodies of the upload and owner endpoints are covered by `http_req` (`form_get` over the same keys).
Replaces the in-kernel fixed-seed `[P-fuzz]` as the coverage-guided check for the journal record decoder.

```
  ok   owner_journal: Done 1129642 runs (300 s, 0 crashes, cov 426)
```

## os/rf — Remote ID and DJI DroneID parsers (2026-12-25)

**All thirty-seven targets now run in CI every night**, with the address sanitizer, 60 s each. The run of 2026-12-30 on
commit a7150a205 (Actions run 52734166214) found no crash; between 493 (`droneid_samples`) and 5,062,557 (`track_pair`)
inputs were tried. Where an entry below says "It has not run in CI", that was so on the day of the entry.

`tools/fuzz/heqk-rf`, five targets (a sixth to a thirtieth are below) over the receive-only RF crates in `os/rf` (backlog R0-2, R0-4 and "malformed event
inputs" of `docs/roadmap/SPECTRUM_AWARE_BACKLOG.md`): `rid_message`, `rid_framing`, `rid_ingest`, `dji_droneid`, and
`radio_environment` (the count of what the Bluetooth and Wi-Fi scans see, added later the same day). Each
target is one call into `os/rf/rf-fuzz`, which states the properties and whose README holds the detail, the two
defects found and the limits. The seed corpus is written by `rf-fuzz`'s `seeds` example at run time; every seed is
made up.

Not kernel code: `os/rf` is not linked into heqk. The run below was made by hand on a development machine (aarch64
macOS, stable Rust with `RUSTC_BOOTSTRAP=1`, `cargo fuzz run -s none`), so **without the address sanitizer**;
`tools/fuzz/run.sh` with the nightly toolchain was not run for it.

```
rid_message:  Done 106266164 runs in 301 second(s)   0 crashes
rid_framing:  Done 129787714 runs in 301 second(s)   0 crashes
rid_ingest:   Done  41639396 runs in 301 second(s)   0 crashes
dji_droneid:  Done 260118616 runs in 301 second(s)   0 crashes
radio_environment:  Done 22916907 runs in 301 second(s)   0 crashes   (its own run, the machine shared with other builds)
```

The first four targets then ran in CI as `tools/fuzz/run.sh` runs them, under the nightly toolchain **with** the
address sanitizer, 60 s each (job "heqk parser fuzzing", Actions run 51769150230, 2026-12-25, `FUZZ: PASS`):

```
rid_message:  Done 2221903 runs      rid_framing:  Done 2736325 runs
dji_droneid:  Done 6031577 runs      rid_ingest:   Done 1555785 runs
```

`radio_environment` ran in CI the same way later that day (Actions run 51815685187): 944309 runs, no crash.

A sixth target, `sensor_ingest`, was added on 2026-12-26 (backlog I-1: the reader of a record from a sensor unit and
the table that takes or refuses it, `os/rf/sensor-ingest`). Run by hand on the same development machine, 300 s from
its nine seeds, **without the address sanitizer**:

```
sensor_ingest:  Done 38853048 runs in 301 second(s)   0 crashes
```

CI then ran it as `tools/fuzz/run.sh` does, 60 s with the address sanitizer (Actions run 51906784067, 2026-12-26,
`FUZZ: PASS`): 1073228 runs, no crash.

A seventh target, `sensor_command`, was added later on 2026-12-26: a sensor unit's reader of the commands its node
may send, and the checks before one is handed to the firmware (`os/rf/sensor-command`, `os/rf/sensor-unit`). Run by
hand on the same development machine, 300 s from its ten seeds, **without the address sanitizer**:

```
sensor_command:  Done 25983220 runs in 301 second(s)   0 crashes
```

CI then ran it as `tools/fuzz/run.sh` does, 60 s with the address sanitizer (Actions run 51979383566, 2026-12-26,
`FUZZ: PASS`): 1830819 runs, no crash.

An eighth target, `sensor_detect`, was added after that on 2026-12-26: a node's path from a sensor's record, once
taken, to an event (`os/rf/sensor-detect` behind the table of `os/rf/sensor-ingest`): bursts into windows and the
hopping detectors, broadcast messages into the Remote ID and DroneID decoders. Run by hand on the same development
machine, 300 s from its seven seeds, **without the address sanitizer**:

```
sensor_detect:  Done 41192179 runs in 301 second(s)   0 crashes
```

CI then ran it as `tools/fuzz/run.sh` does, 60 s with the address sanitizer (Actions run 52002285996, 2026-12-26,
`FUZZ: PASS`): 1610361 runs, no crash.

On 2026-12-27 the target's check gained what must hold for records that did not arrive (record numbers passed
over, and a unit's count of dropped observations) and an eighth seed. Run by hand again on the same development
machine, 300 s, **without the address sanitizer**:

```
sensor_detect:  Done 53485479 runs in 301 second(s)   0 crashes
```

Later on 2026-12-27 the record layout gained a fourth kind of observation, a list of bursts (`os/rf/sensor-ingest`;
`os/rf/sensor-unit` writes it, `os/rf/sensor-detect` reads it), and the sixth and the eighth target got seeds for it.
Both were run by hand again on the same development machine, 300 s each, **without the address sanitizer**:

```
sensor_ingest:  Done 39846467 runs in 301 second(s)   0 crashes
sensor_detect:  Done 15743949 runs in 301 second(s)   0 crashes
```

Later still on 2026-12-27 the layout gained a fifth kind of observation, a band's noise floor, and the eighth
target's check a watch (`os/rf/sensor-detect`, module `reception`) that is fed every floor the path passes on and is
held to what it may say: reception degraded only on a reading shown outside its range that ends a stretch longer
than the set time, restored only after that and on a reading shown inside. The sixth and the eighth target got one
seed more each. Both were run by hand again on the same development machine, 300 s each, **without the address
sanitizer**:

```
sensor_ingest:  Done 41426035 runs in 301 second(s)   0 crashes
sensor_detect:  Done 23915657 runs in 301 second(s)   0 crashes
```

Last on 2026-12-27 the layout gained a sixth kind of observation, a span that stays on air, and the eighth target's
check what must hold of a span the path passes on and of the two rules for what stays on air: a span passed on is
the one its record states, a rule fires only on the span just passed on and only past the node's own thresholds,
and every span record is passed on or counted as late, never both and never neither. The sixth and the eighth
target got one seed more each. Both were run by hand again on the same development machine, 300 s each, **without
the address sanitizer**:

```
sensor_ingest:  Done 37193596 runs in 301 second(s)   0 crashes
sensor_detect:  Done 37958496 runs in 301 second(s)   0 crashes
```

None of the four versions of 2026-12-27 has run in CI: the fuzz job starts on changes under `tools/fuzz/` and the
kernel, and these changes touched neither.

A ninth target, `ais_line`, was added on 2026-12-27 (backlog U-3: the reader of the lines of text a receiver of
ships' position broadcasts hands over, the two position reports in them, and the check on two places in a row,
`os/rf/ais-decoder`). A line is read or refused and nothing else, a line read has the checksum it states, a report
comes only from one line of the stated length with every field inside its width, and a place is given exactly when
it is on the globe. Run by hand on the same development machine, 300 s from its nine seeds (built from the layout,
no recording), under a memory limit of 2048 MB, **without the address sanitizer**:

```
ais_line:  Done 28382950 runs in 301 second(s)   0 crashes
```

It has not run in CI.

A tenth target, `adsb_frame`, was added later on 2026-12-27 (backlog U-4: the reader of the 14-byte frames aircraft
broadcast on 1090 MHz, the position and velocity reports in them, and the place from two reports or from one beside
a known place, `os/rf/adsb-decoder`). A fuzzer cannot find a 24-bit parity, so the check reads each frame as
received and again with the right parity put in: read that way, one bit changed is refused, every field is inside
its range, and a pair of reports gives a place on the globe or none. Run by hand on the same development machine,
300 s from its sixteen seeds (built from the layout, no recording), under a memory limit of 2048 MB, **without the
address sanitizer**:

```
adsb_frame:  Done 18359419 runs in 301 second(s)   0 crashes
```

It has not run in CI.

An eleventh target, `burst_list`, was added on 2026-12-28. It is not a parser: it gives the sorter of a list of
bursts and the two detectors of hoppers behind it (`os/rf/burst-sorter`, `hop-detector`, `elrs-detector`) whatever
times and frequencies a band may hold, and holds them to a well-formed result under both of the sorter's set-ups,
the same result twice, and the same result when the whole list is moved in time and frequency. It does not say the
sorting is right: of 57 faults put into the sorter, the check and its pinned seeds stop 26, and the sorter's own
tests stop the rest (`os/rf/rf-fuzz/README.md`). Run by hand on the same development machine, 300 s from its twelve
seeds (lists built here, no recording), under a memory limit of 2048 MB, **without the address sanitizer**; a run
sorts a list six times, so it is far slower than a parser's:

```
burst_list:  Done 101441 runs in 301 second(s)   0 crashes
```

It has not run in CI.

A twelfth target, `spectra`, was added later on 2026-12-28: frames of 64 levels, at whatever times a front end
states (the same again, a gap, a step back, the end of the counter), through `os/rf/spectrum-ingest` with the
extractor, the sorter, the detectors of hoppers and the detector of what stays on air inside it. It holds the
pipeline to its own books (frames, windows, counts, the order of events), to the evidence rules for every firing,
and to the same events when the clock's origin or the levels' reference is moved. Building it found two defects,
both fixed in the same change (`os/rf/rf-fuzz/README.md`): arithmetic on frame times that overflowed at the end of
the counter and on a time that goes back, and means of levels rounded toward zero, which made a span's level depend
on the reference by up to 0.2 dB. The first fuzzer run stopped within seconds on a property of the check that was
wrong, not on the code; with that corrected, run by hand on the same development machine, 300 s from its eighteen
seeds (frames built here, no recording), under a memory limit of 2048 MB, **without the address sanitizer**:

```
spectra:  Done 77483 runs in 301 second(s)   0 crashes
```

It has not run in CI.

A thirteenth target, `correlate`, was added later the same day: firings of the two rules for hoppers, frames of
location broadcasts and spans from four receivers, told to `os/rf/rf-correlate` in any order, at any times (the
same again, a step back, the end of the counter), each with whatever bound its caller states. It holds every
hypothesis to the evidence rules (`Inferred`, no alert, no identity, under its kind's most), to resting on exactly
what its kind names, to a pairing only of what was surely on air together by the times and bounds the hypothesis
states, to being said once, and to the same hypotheses when the clock's origin or two receivers' numbers are
changed. It found no defect in the correlator. 32 faults put into the correlator one at a time are all stopped by
the tests of `os/rf/rf-fuzz`, 24 of them by a stated property and 8 only by the test that pins the seeds
(`os/rf/rf-fuzz/README.md`). Run by hand on the same development machine, 300 s from its twenty-four seeds (steps
built here, no recording) and the corpus of an earlier run, under a memory limit of 2048 MB, **without the address
sanitizer**:

```
correlate:  Done 2547393 runs in 301 second(s)   0 crashes
```

It has not run in CI.

A fourteenth target, `iq_samples`, followed: the bytes of a recording of complex samples, in each of four formats,
through the reader (`os/rf/capture-replay`) and the transform (`os/rf/iq-spectrum`) into the pipeline. It holds
the report to its own books (samples and bytes left over add up to the bytes given, frames are what that many
samples make, the level is no higher than both branches at full scale give), to the same events however the bytes
are cut into pieces, to the same books the other way round when I and Q are exchanged, and the transform to frame
times that follow from the stated start, to levels in range and tied to the energy of the frame's samples, and to
a tone landing in the bin of its frequency. Its fixed-seed run in `cargo test` found one defect before any fuzzer
ran: `iq-spectrum` added a stream's stated start and the time into the stream without a bound, so a stream said to
begin within its own length of the end of the 64-bit counter stopped a build with overflow checks and gave wrapped
times without. Fixed, with a test in that crate. Of 36 faults put into the two crates one at a time, the tests of
`os/rf/rf-fuzz` stop 35, 22 by a stated property and 13 only by the test that pins the seeds; the one left changes
a level by under a tenth of a decibel at the check's frame length and is stopped by `iq-spectrum`'s own tests
(`os/rf/rf-fuzz/README.md`). Run by hand on the same development machine, 300 s from its nineteen seeds (samples
computed here, no recording), under a memory limit of 2048 MB, **without the address sanitizer**:

```
iq_samples:  Done 571785 runs in 301 second(s)   0 crashes
```

It has not run in CI.

A fifteenth target, `emitter_area`, followed: up to eight stations, a searched area and up to eight bursts through
`os/rf/emitter-position`, which says which arrivals at several receivers can be one burst and in what area its
emitter lies. The check works the arrivals out itself from a place it knows, with whole numbers (the distance
rounded down and up, the time light or the slowest signal allowed takes, each receiver's clock bound either side),
so the conditions the crate's promises rest on hold by construction. It holds the crate to them: a burst is never
split, and if the emitter is in the searched area and height range the answer is never "inconsistent" and an area
given holds it; and to the same answer with the stations in the other order, from another origin and at a later
time, and to a tighter area or "no place fits" when there is more room for cells. It found no defect. Of 41 faults
put into the crate one at a time, the tests of `os/rf/rf-fuzz` stop 40, 31 by a stated property and 9 only by the
test that pins the seeds; the one left is stopped by the crate's own tests (`os/rf/rf-fuzz/README.md`). Run by hand
on the same development machine, 300 s from its thirty-seven seeds (scenes computed here, nothing measured), under
a memory limit of 2048 MB, **without the address sanitizer**:

```
emitter_area:  Done 418710 runs in 301 second(s)   0 crashes
```

It has not run in CI.

A sixteenth target, `update_store`, followed: the life of one sensor unit through `os/rf/sensor-update`, the rules
for which image a unit starts and the store of two copies their state is kept in. Bytes spell the life: images
offered, written, staged, kept, given up and damaged, the unit started again and again, and writes to the store cut
short at any byte; or the store is taken as the 48 bytes found. The check holds the crate to what it states: nothing
starts that the verifier refused, that is below the floor or that is older than an image that was kept; the floor
never falls; an image on trial starts no more often than it was given starts and is kept only after its handshake
and its self-test; and after a write cut at any byte the store holds the state before the write or the state being
written. It broke none of that. It did show one thing the rules allow and the requirement they follow does not:
when the kept image cannot run, the other slot's image is started and becomes the kept one even if it was offered
and never kept (its trial ran out or was given up on an earlier start, or it was written and never staged). The rules
were changed the same day: the store marks a slot as holding nothing proven before an image is written to it, the
mark goes only when an image is kept, and nothing is started off trial from a marked slot
(`os/rf/sensor-update/README.md`, with what it costs). The check now forbids such a start. The crate's statement of when a cut write is safe was also made exact (over bytes erased to all zeros
or all ones, not to any one value). Of 65 faults put into the changed crate one at a time, the tests of
`os/rf/rf-fuzz` stop 64, 59 by a stated property and 5 only by the test that pins the seeds; the one left changes nothing
(`os/rf/rf-fuzz/README.md`). Run by hand on the same development machine, 300 s each time (before the change from
forty-five seeds, after it from forty-nine; lives made up here), under a memory limit of 2048 MB, **without the
address sanitizer**:

```
update_store:  Done 2853012 runs in 301 second(s)   0 crashes   (before the change)
update_store:  Done 3621482 runs in 301 second(s)   0 crashes   (after the change)
```

It has not run in CI.

A seventeenth target, `track_pair`, came with it: two position reports of one sender through `os/rf/track-check`,
which the two decoders of position broadcasts hand their reports to. The crate gives a distance two places are at
least apart, every rounding toward the smaller, and calls a track implausible when joining them needs more than the
caller's limit. The check works out, with whole numbers, a way between the two places on the same sphere (along a
meridian and then along the parallel nearer a pole, or over either pole) and holds the distance under it; on one
meridian and on the equator, where the answer is a chord, it holds it between a lower and an upper bound of that
chord; and it holds the verdict to the speed the distance and the time give. It found no defect. Of 32 faults put into the
crate one at a time, the tests stop all, 28 by a stated property and 4 only by the test that pins the seeds. Run
by hand, 300 s from its twenty-four seeds (places made up here), under a memory limit of 2048 MB, **without the
address sanitizer**:

```
track_pair:  Done 95852201 runs in 301 second(s)   0 crashes
```

It has not run in CI.

An eighteenth target, `clock_life`, followed: one life of a sensor's clock through `os/rf/evidence-time`, the
estimate of common time, with a bound, that evidence is to be stamped with. The check keeps a world the clock is
never told (the oscillator's count and the common time, with the oscillator running true, or as slow or as fast as
the stated drift allows) and hands the clock readings that are true to within what they state, that are not, that
are not authenticated, or that state no bound. It holds the crate to what it says a bound rests on: while the drift
is within what was stated and the last reading taken with a bound was true, the common time of every moment is
inside its stamp's interval, timed exactly or early or late by what the caller says it may be; a reading found too
far from the clock for both to be true is taken with a bound that holds both; order between two moments is said
only where the bounds say it, and is then the true order. **It found a defect on its seeds**: the stamp of an event
timed early, by an amount the caller stated, could have an interval that ended before the event, because the drift
was taken up to the count the event was timed at and not over the timing error too (1 µs for an event timed 10 ms
early at 100 parts in a million; 1,111 µs in the seed with the most drift a configuration may state). The crate's own
simulations timed every event exactly. It is fixed, with a test of the worked figures. Of 43 faults put into the crate one at a time, the tests of `os/rf/rf-fuzz` stop all, 42 by a stated property and 1 only by the test that pins the seeds (the first run stopped 39; three properties and a seed were added). Run by
hand, 300 s from its twenty-two seeds (lives made up here), under a memory limit of 2048 MB, **without the address
sanitizer**:

```
clock_life:  Done 1647898 runs in 301 second(s)   0 crashes
```

It has not run in CI.

A nineteenth target, `airtime`, followed: one life of a receiver's slices through the tally of `os/rf/slice-airtime`,
which adds up the time something was on air in a slice within one hour and promises that the sum is never too high.
The check keeps what is truly on air (a repeating pattern the tally is never told) and hands the tally readings that
are true measurements of their windows or state less: reported twice, late, overlapping, from another boot, with time
passing unreported and across restarts. It holds each slice's sum under what was truly on air from where the sum
begins to the end of the last window counted, holds that stretch within the hour, and holds the sum equal to a second
count kept window by window. It found no defect. Of 45 faults put into the tally one at a time, 44 were stopped, each by a stated
property, and one changes nothing (`os/rf/rf-fuzz/README.md` has the list and what the first run missed). Run by hand, 300 s from its eighteen seeds
(lives made up here), under a memory limit of 2048 MB, **without the address sanitizer**:

```
#19	INITED cov: 175 ft: 469 corp: 18/646b exec/s: 0 rss: 26Mb
#7506990	DONE   cov: 188 ft: 963 corp: 225/12932b lim: 4096 exec/s: 24940 rss: 28Mb
Done 7506990 runs in 301 second(s)
```

It has not run in CI.

A twentieth target, `airtime_meter`, followed: the meter of `os/rf/slice-airtime`, which counts from the spectra
themselves the share of a window in which anything was on air in a slice. The check makes the spectra, so it knows in
which frames something was on air in each slice and in which bin. It holds each share under what was truly on air, holds
it equal to the frames in which a bin wholly in the slice was at or above the limit, and holds the sum of a tally fed
with the readings under what was truly on air. It found no defect. Of 40 faults put into the meter one at a
time, 39 were stopped, each by a stated property, and one changes nothing (`os/rf/rf-fuzz/README.md`). Run by hand, 300 s from its
twenty-one seeds (lives made up here), under a memory limit of 2048 MB, **without the address sanitizer**:

```
#22	INITED cov: 180 ft: 401 corp: 16/283b exec/s: 0 rss: 26Mb
#11480840	DONE   cov: 183 ft: 707 corp: 109/3397b lim: 4096 exec/s: 38142 rss: 27Mb
Done 11480840 runs in 301 second(s)
```

It has not run in CI.

A twenty-first target, `graph_ledger`, followed: one life of `os/rf/rf-graph-cost`, the host model that turns RF records
into graph writes and stores them under the graph's rules. The check keeps a second account of every node and edge and
of who is charged for them. It found two defects in the ledger: an edge pushed out to make room could take with it a
node the new edge needed, which came back with a new first-seen time and charged to another writer whatever its quota;
and a refused write could already have cost another writer an edge. Both are fixed, and the crate has a test for each
that fails on the ledger as it was. Of 62 faults put into the crate one at a time, all were stopped, each by a stated
property (`os/rf/rf-fuzz/README.md`). Run by hand, five runs of 60 s side by side from its twenty-two seeds (lives made
up here), each under a memory limit of 2048 MB, **without the address sanitizer**; no crash:

```
seed 1: 64861 runs in 61 s, cov 588 to 689
seed 2: 62098 runs in 61 s, cov 588 to 683
seed 3: 61227 runs in 61 s, cov 588 to 688
seed 4: 67051 runs in 61 s, cov 588 to 691
seed 5: 63732 runs in 61 s, cov 588 to 681
```

It has not run in CI.

A twenty-second target, `band_lookup`, followed: spans of any centre and width looked up in `os/rf/band-plan`, against
the same question answered in 128-bit arithmetic. It found one defect: a span whose lower edge would lie below zero was
cut there and its upper edge taken from the cut one, so that it was said to reach higher than it does. It is fixed, and
the crate has a test that fails on the lookup as it was. Of 27 faults put into the crate one at a time, all were stopped,
each by a stated property (`os/rf/rf-fuzz/README.md`). Run by hand, five runs of 60 s side by side from its fourteen
seeds (spans made up here), each under a memory limit of 2048 MB, **without the address sanitizer**; no crash:

```
seed 1: 419859 runs in 61 s, cov 173 to 178
seed 2: 501006 runs in 61 s, cov 173 to 178
seed 3: 512935 runs in 61 s, cov 173 to 178
seed 4: 514035 runs in 61 s, cov 173 to 178
seed 5: 478768 runs in 61 s, cov 173 to 178
```

It has not run in CI.

A twenty-third target, `node_exchange`, followed: the life of two nodes that tell each other what they measured
(`os/rf/node-exchange`), over a link that loses, repeats and reorders, beside a peer that lies. It was written with the
crate and found one defect in it before either was committed: records a node had taken and forgotten could be counted as
missing. Of 75 faults put into the crate one at a time, all were stopped by a stated property, one of them only after a
seed was added (`os/rf/rf-fuzz/README.md`). Run by hand, five runs of 60 s side by side from its twenty-eight seeds (lives
made up here), each under a memory limit of 2048 MB, **without the address sanitizer**; no crash:

```
seed 1: 953947 runs in 61 s, cov 455 to 1172
seed 2: 904708 runs in 61 s, cov 455 to 1164
seed 3: 930270 runs in 61 s, cov 455 to 1156
seed 4: 922185 runs in 61 s, cov 455 to 1168
seed 5: 942396 runs in 61 s, cov 455 to 1163
```

It has not run in CI.

A twenty-fourth target, `heard_by_both`, followed: what two nodes are said to have measured on the same frequencies at the
same time (`os/rf/node-exchange`, module `together`), on made-up air of which every 10 ms is known. It found nothing. Of 61
faults put into the module one at a time, the first run stopped 53; the check was widened, a condition that could never
matter was taken out of the module, and all 60 of the list as it then stood were stopped, each by a stated property
(`os/rf/rf-fuzz/README.md`). Run by hand, five runs of 60 s side by side from its twenty-eight seeds (made up here), each
under a memory limit of 2048 MB, **without the address sanitizer**; no crash:

```
seed 1: 270272 runs in 61 s, cov 261 to 336
seed 2: 245731 runs in 61 s, cov 261 to 336
seed 3: 238506 runs in 61 s, cov 261 to 336
seed 4: 256600 runs in 61 s, cov 261 to 336
seed 5: 273856 runs in 61 s, cov 261 to 336
```

It has not run in CI.

A twenty-fifth target, `peer_clock`, followed: how one node measures another's steady clock over their channel and places
the other's records on its own (`os/rf/node-exchange`, module `clocks`), on two made-up oscillators and a link that delays,
loses and repeats. It found nothing. Of 67 faults put into the module one at a time, the first run stopped 64, thirteen only
by pinned values; the check was given a second account of every answer and place, and all 67 were stopped, each by a stated
property (`os/rf/rf-fuzz/README.md`). Run by hand, five runs of 60 s side by side from its twenty-three seeds (made up here),
each under a memory limit of 2048 MB, **without the address sanitizer**; no crash:

```
seed 1: 1956472 runs in 61 s, cov 133 to 146
seed 2: 2136629 runs in 61 s, cov 133 to 146
seed 3: 1780175 runs in 61 s, cov 133 to 146
seed 4: 1934840 runs in 61 s, cov 133 to 146
seed 5: 1934178 runs in 61 s, cov 133 to 146
```

It has not run in CI. The record and the comparison changed with it, so `node_exchange` and `heard_by_both` were run again the
same way: 2,664,706 and 755,373 runs, no crash.

A twenty-sixth target, `two_nodes`, followed: two whole nodes, from what their receivers measure to what they find that both
heard (`os/rf/node-exchange`, module `node`), on made-up air, with oscillators that drift, over a link that loses, repeats and
reorders, with either node starting again, beside a peer that lies. It found nothing. Of 49 faults put into the module one at
a time, the first run stopped 41, nine only by pinned values; the check was given a second account of every span, proposal
and time of the next thing to do, and all 49 were stopped, each by a stated property (`os/rf/rf-fuzz/README.md`). Run by hand,
five runs of 60 s side by side from its twenty-seven seeds (made up here), each under a memory limit of 2048 MB, **without the
address sanitizer**; no crash:

```
seed 1: 201387 runs in 61 s, cov 662 to 938
seed 2: 202500 runs in 61 s, cov 662 to 927
seed 3: 205545 runs in 61 s, cov 662 to 935
seed 4: 201410 runs in 61 s, cov 662 to 932
seed 5: 205105 runs in 61 s, cov 662 to 931
```

It has not run in CI. A record may state since then that its sender has no common time, so `node_exchange` and `heard_by_both`
were run again the same way: 2,513,655 and 725,099 runs, no crash.

A twenty-seventh target, `node_restarts`, followed: a node with what it keeps across a restart (`os/rf/node-exchange`, module
`kept`: its epoch and where it stands with each peer, as bytes for two copies of a store), whose power goes at any moment and
in any write, beside a node that stays. Writing it showed a defect in the code as merged: what the next record has still to
say (how many are missing, and that the peer started again) was not part of the position kept, and a restart lost it. Its
first runs failed three times on the store, and a node that knows nothing now erases both copies before its first write. Of
31 faults put into the module and 5 into the lines for what is owed, the first run stopped 27 of 32 and 3 of 7; three seeds
had not done what they were named for, and the check's own count after a restart of the other node was wrong. With that put
right 30 of 31 and 5 of 5 were stopped by a stated property, and the one left by a test in the crate
(`os/rf/rf-fuzz/README.md`). Run by hand, five runs of 60 s side by side from its thirty seeds (made up here), each under a
memory limit of 2048 MB, **without the address sanitizer**; no crash:

```
seed 1: 831681 runs in 61 s, cov 678 to 1031
seed 2: 814526 runs in 61 s, cov 678 to 1028
seed 3: 811222 runs in 61 s, cov 678 to 1030
seed 4: 803214 runs in 61 s, cov 678 to 1029
seed 5: 776329 runs in 61 s, cov 678 to 1024
```

It has not run in CI, and nothing has been written to a store. `node_exchange` was run again the same way: 3,911,129
runs, no crash.

The check then came to stand on the crate's module `life`, which puts a node and what it keeps together so that the order
between them is not the caller's, and the two nodes enrol each other anew while one runs. Of 22 faults put into `life` and 4
more into `kept`, the first run stopped 20 and all 4, one only by pinned values; three properties were stated that had not
been, and all were stopped by a stated property (`os/rf/rf-fuzz/README.md`). Run by hand again the same way from thirty-seven
seeds; no crash:

```
seed 1: 702493 runs in 61 s, cov 769 to 1130
seed 2: 699152 runs in 61 s, cov 769 to 1125
seed 3: 683425 runs in 61 s, cov 769 to 1131
seed 4: 677745 runs in 61 s, cov 769 to 1128
seed 5: 690262 runs in 61 s, cov 769 to 1131
```

It has not run in CI.

The records the node took then went into places of a store (the crate's module `held`), and a record is let go of only when
both copies of the node's own store stand past it. Of 25 faults put into `held` and 7 more into `kept`, the first run stopped
24 and all 7; three faults from the lists before were no longer stopped by a stated property. Three seeds were added and the
check tells the start what is held in the reverse order again; after that every fault of all five lists was stopped by a
stated property (`os/rf/rf-fuzz/README.md`). Run by hand again the same way from fifty-two seeds; no crash:

```
seed 1: 519924 runs in 61 s, cov 1076 to 1504
seed 2: 505020 runs in 61 s, cov 1076 to 1510
seed 3: 520415 runs in 61 s, cov 1076 to 1508
seed 4: 524282 runs in 61 s, cov 1076 to 1509
seed 5: 518615 runs in 61 s, cov 1076 to 1511
```

It has not run in CI, and nothing has been written to a store.

The node, its store and its places then became one value (the crate's module `station`) that names the one thing to write
next, and the check does what it names in place of choosing the order itself. Random lives found two faults in `station`
before any was put in: a mark written after the records it was owed for had gone, and a life that let go of nothing before
it had written a copy. Both are corrected. Of 35 faults put into `station` the first run stopped 26; after four changes to
the check, one rule removed and two faults left to the crate's own tests, all 30 left were stopped by a stated property, and
so were the lists from before but for one fault of `life` that the crate's own tests now stop (`os/rf/rf-fuzz/README.md`).
The first five runs by hand then stopped twice on a third fault, which no fault list and no random life had shown: a mark's
place erased before the places of the records it sets apart. The places are now erased in the order their entries were kept,
and two faults for it are in the list of `held`. Run by hand again the same way from sixty-four seeds; no crash:

```
seed 1: 402609 runs in 61 s, cov 1447 to 2070
seed 2: 399394 runs in 61 s, cov 1447 to 2059
seed 3: 389354 runs in 61 s, cov 1447 to 2066
seed 4: 378285 runs in 61 s, cov 1447 to 2079
seed 5: 378070 runs in 61 s, cov 1447 to 2063
```

The same five again, which the fuzzer takes much the same way: 1,935,663 runs, no crash.
It has not run in CI, and nothing has been written to a store.

A twenty-eighth target, `station_peers`, followed on 2026-12-28: the same module with three peers whose records go into the
same six places, while places change hands and the power goes in any write. Writing it showed a gap in the module before any
of it ran: a peer enrolled after the start was in one copy of the store when a record could be taken, and with that copy lost
the records in the places were of a peer the node no longer knew. `station` now takes no record until both copies hold who
the peers are. Random lives stopped on the first form of that rule (an enrolment that changes nothing asked for no write, and
the node waited for one without end), which is corrected. Of 42 faults put into `station`, `held`, `life` and `kept` for what
several peers add, the first run stopped 40 by a stated property; the check now says that in the end no answer waits, and all
42 are stopped by one. Of the lists from before, two faults of `kept` can no longer be reached through `station` and are
stopped by the crate's own tests, one with a test added (`os/rf/rf-fuzz/README.md`). Run by hand, five runs of 60 s side by
side from its forty-four seeds (made up here), each under a memory limit of 2048 MB, **without the address sanitizer**; no
crash:

```
seed 1: 383145 runs in 61 s, cov 913 to 1451
seed 2: 371093 runs in 61 s, cov 913 to 1450
seed 3: 362616 runs in 61 s, cov 913 to 1455
seed 4: 374446 runs in 61 s, cov 913 to 1455
seed 5: 379434 runs in 61 s, cov 913 to 1445
```

`node_restarts` was run again the same way with the rule in it, from its sixty-four seeds: 1,864,180 runs, no crash. Neither
has run in CI in this form, and nothing has been written to a store.

A twenty-ninth target, `channel_occupancy`, followed on 2026-12-28 (backlog U-8): the meter of `os/rf/channel-occupancy`, which
adds up the energy readings a radio took on one 802.15.4 channel at a time and says what share of each channel's samples were
at or above a set level. It reads no frame. The check holds each window to a second account worked out from the readings. It
found nothing in the crate; its first random inputs stopped once on the check itself. All 52 faults put into the crate were
stopped by a stated property in the first run (`os/rf/rf-fuzz/README.md`). Run by hand, five runs of 60 s side by side from
its thirty-four seeds (made up here), each under a memory limit of 2048 MB, **without the address sanitizer**; no crash:

```
seed 1: 377167 runs in 61 s, cov 205 to 210
seed 2: 486683 runs in 61 s, cov 205 to 212
seed 3: 372466 runs in 61 s, cov 205 to 210
seed 4: 351978 runs in 61 s, cov 205 to 210
seed 5: 403932 runs in 61 s, cov 205 to 212
```

It has not run in CI. No radio was connected, and the form of a reading is a proposal.

A thirtieth target, `channel_change`, followed the same day: the module `change` of that crate, which is handed each channel's
share window after window and says when a channel that was quiet has been occupied for longer than a set time, and the other
way round. It names nothing that was on the channel. The check reads a second account back from the list of shares, and holds the
watch `os/rf/sensor-detect` has for any band (`occupancy`) to the same answers. It found nothing in either. Of 41 faults put
into the module, 39 were stopped by a stated property in the first run and two change nothing that can be seen; of 20 put
into the watch, 19 and one (`os/rf/rf-fuzz/README.md`). Run by hand in its final form, five runs of 60 s side by side from
its thirty-four seeds (made up here), each under a memory limit of 2048 MB, **without the address sanitizer**; no crash:

```
seed 1: 615460 runs in 61 s, cov 210 to 217
seed 2: 681219 runs in 61 s, cov 210 to 217
seed 3: 697458 runs in 61 s, cov 210 to 217
seed 4: 657529 runs in 61 s, cov 210 to 217
seed 5: 674925 runs in 61 s, cov 210 to 217
```

It has not run in CI. The shares are made up.

A thirty-first target, `tracks_several`, came on 2026-12-29: the module `several` of `os/rf/track-check`, which pairs each
sender's position reports and counts how many senders had an implausible step within a set time. The count names no cause.
The check keeps a second account for every sender and holds the count to it: never above the senders that had such a step,
and exactly that many while no sender was wiped from the table. It found nothing in the module. Of 36 faults put into the
module, the first run stopped 34; one of the other two showed a gap in the check (its senders' keys all differed in their
low bits), which was closed, and one changes nothing that can be seen (`os/rf/rf-fuzz/README.md`). Run by hand in its final
form, five runs of 60 s side by side from its thirty seeds (made up here), each under a memory limit of 2048 MB, **without
the address sanitizer**; no crash:

```
seed 1: 2180286 runs in 61 s, cov 278 to 354
seed 2: 2227361 runs in 61 s, cov 278 to 354
seed 3: 2157070 runs in 61 s, cov 278 to 354
seed 4: 2222460 runs in 61 s, cov 278 to 354
seed 5: 2253389 runs in 61 s, cov 278 to 354
```

It has not run in CI. The reports are made up; no receiver was connected.

The same day the checks of the Remote ID payload took one more property: `os/rf/rf-evidence` keeps the first value of a kind a
payload carries and now counts the others, and `rid_message`, `rid_framing` and `rid_ingest` hold that count to a second
account taken message by message. Of 11 faults put into the count, all were stopped by a stated property. `rid_message` was
run by hand in that form, five runs of 60 s side by side from its seeds (two of them new), each under a memory limit of
2048 MB, **without the address sanitizer**: 16,164,887 runs, cov 222 to 388, no crash. It has not run in CI in this form.

`ais_line` took one more property the same day: `os/rf/ais-decoder` now hands each position report to the tracker of
several senders, and the check holds what is handed over, and that every report is ruled on against the same sender's last
one, to an account of its own. Of 7 faults put into the hand-over, all were stopped by a stated property. Run by hand in that
form, five runs of 60 s side by side from its seeds (three of them new), each under a memory limit of 2048 MB, **without the
address sanitizer**: 8,110,777 runs, cov 134 to between 217 and 221, no crash. It has not run in CI in this form.

`adsb_frame` took the same for aircraft: `os/rf/adsb-decoder` has a keeper that pairs the frames of several aircraft by
sender into places, and the check holds it to an account of each sender's last two reports, and to a second keeper with two
places that forgets. Of 18 faults put into the keeper the first run stopped 15; the other three were gaps in the check (no
seed from a sender that is not a transponder, the keeper's books not read, a table never full), which were closed, and the
second run stopped all 18 (`os/rf/rf-fuzz/README.md`). Run by hand in that form, five runs of 60 s side by side from its
seeds (five of them new), each under a memory limit of 2048 MB, **without the address sanitizer**: 15,984,229 runs, cov 119
to between 162 and 164, no crash. It has not run in CI in this form.

`iq_samples` took the correction of a recording: `os/rf/capture-replay` works out from a recording's sums the offset of each
branch, the part of Q that is a copy of I and the difference in gain, and a second run takes them out of every sample. The
check works every corrected sample out itself, and holds the second run to the events of a plain run over samples corrected
outside the reader. Of 33 faults put into it the first run stopped 31, three of them only by a pinned figure; the check did
not yet work a corrected sample out, and with that added the second run stopped all 33 by a stated property
(`os/rf/rf-fuzz/README.md`). Run by hand in that form, five runs of 60 s side by side from its seeds (four of them new), each
under a memory limit of 2048 MB, **without the address sanitizer**: 276,758 runs, cov 616 to between 702 and 708, no crash.
It has not run in CI in this form.

`rid_ingest` took the signature pages that come before anything else of their sender (`os/rf/rid-ingest` keeps those of up to
four transmitters and hands them to the first track): the check keeps its own account of them beside the table. All of 18
faults put in were stopped by a stated property (`os/rf/rf-fuzz/README.md`). Run by hand in that form, five runs of 60 s side
by side from its seeds (five of them new), each under a memory limit of 2048 MB, **without the address sanitizer**:
19,659,258 runs, cov 607 to between 1023 and 1027, no crash. It has not run in CI in this form.

`aircraft_samples` is the thirty-second check: samples at 1090 MHz through `os/rf/adsb-decoder`'s `pulses`, either any
samples or up to sixteen frames the check puts on air. It holds the frames, their starts and the places tried to a second
account that makes every sum anew at every start, and asks that frames on air with nothing else all come out. Of 28 faults
put in the first run stopped 26; two seeds were missing, and with them the second run stopped all 28 by a stated property
(`os/rf/rf-fuzz/README.md`). Run by hand, five runs of 60 s side by side from nineteen seeds, each under a memory limit of
2048 MB, **without the address sanitizer**: 765,787 runs, cov 98 to 159, no crash. It has not run in CI.

`ship_samples` is the thirty-third check: samples of one ship channel through `os/rf/ais-decoder`'s `signal`, either any
samples or up to eight messages the check puts on air. It holds the messages, their ends and the stretches tried to a second
account that makes every average anew, and asks that messages on air with nothing else all come out once. Of 38 faults put in
the second run stopped 35 by a stated property; the three left change nothing that can be seen (`os/rf/rf-fuzz/README.md`).
Run by hand, five runs of 60 s side by side from eighteen seeds, each under a memory limit of 2048 MB, **without the address
sanitizer**: 341,767 runs, cov 294 to between 333 and 335, no crash. It has not run in CI.

`channel_cut` is the thirty-fourth check: samples of a band through `os/rf/iq-spectrum`'s `channel`, which cuts one channel
out of it. It holds the refusals to their conditions, the output to the height of the input, and, at a quarter of the sample
rate, a half and nought, every sample to a second account that makes every average anew. Of 32 faults put in the second run
stopped 30 by a stated property, one more by a pinned figure, and the last is stopped by a test in the crate
(`os/rf/rf-fuzz/README.md`). Run by hand, five runs of 60 s side by side from fourteen seeds, each under a memory limit of
2048 MB, **without the address sanitizer**: 800,385 runs, cov 98 to 127, no crash. It has not run in CI.

`iq_samples` was run again after the cutting of a recording's bytes into samples moved into a part that `os/rf/capture-replay`'s
new `broadcasts` shares: by hand, five runs of 60 s side by side, each under a memory limit of 2048 MB, **without the address
sanitizer**: 314,585 runs, cov up to 707, no crash. `broadcasts` itself has no fuzz check; the readers behind it have
(`aircraft_samples`, `ship_samples`, `channel_cut`).

`droneid_levels` and `droneid_samples` are the thirty-fifth and thirty-sixth checks: the two modules of `os/rf/dji-droneid-signal`,
which take a DJI DroneID burst from samples to its bytes. Each takes any input at all, or a frame the check codes itself from
the standard, and holds it to coming back whole. `droneid_samples` found two defects: a burst that begins with the first sample
was lost when its start was judged too early, and so was a burst whose spacing looked best one symbol late. Run by hand after the fix, five runs of 60 s side by side for each target, each
under a memory limit of 2048 MB, **without the address sanitizer**: `droneid_levels` 348,395 runs, cov 88 to 96;
`droneid_samples` 28,051 runs, cov 232 to 240; no crash. `dji_droneid` was run again in the same way after
`dji-droneid-decoder`'s plausibility gate came to ask for the frame's CRC: 21,876,749 runs, cov 119 to 204, no crash; its
fixed-seed test had found a record with nothing in it, which is no longer made. None of these has run in CI. The faults put in
are in `os/rf/rf-fuzz/README.md`.

`navigation_health` is the thirty-seventh check: the serial line of a navigation module through `os/rf/navigation-health`, beside
a second account of its frames and of what is said of them. Run by hand, five runs of 60 s side by side, each under a memory
limit of 2048 MB, **without the address sanitizer**: 1,021,328 runs, cov 266 to 300, no crash. Run again in the same way
after an F10's gain message was added to the crate and the check: 878,423 runs, cov 281 to 316, no crash. It has not run in CI. The faults
put in are in `os/rf/rf-fuzz/README.md`.

`adsl_packet`, `adsl_samples` and `own_clients` (2027-01-02) hold their checks in the target and not in `os/rf/rf-fuzz`, so the
workspace's own tests do not run them with a fixed seed; the crates' tests cover the same ground. They need no seeds: each
makes valid input out of any bytes. `adsl_packet` takes a packet of a light aircraft at 868 MHz as it is, and one it scrambles
itself as the published format says: that one is read, with any one bit changed it is refused, and so it is under a key number
set aside for encryption. `adsl_samples` takes any samples of the channel, or up to six packets it puts on air, which come out
once each. `own_clients` holds the watch over the node's own Wi-Fi clients to a second account that goes back through everything
that happened, and a watch started again to what the last one had learned. Of 16 faults put in by hand the targets stopped 13.
Of the other three, one changed nothing that can be seen, one was code that did nothing and is gone, and one reads clean packets
as before and is stopped by a test in `adsl-decoder`. Run by hand, one run each of 45 to 50 s under a memory limit of 2048 MB,
**without the address sanitizer**: 24,275,600 runs, cov 95; 107,744 runs, cov 158; 2,070,482 runs, cov 208; no crash. None
has run in CI.
