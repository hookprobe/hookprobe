<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# unit-link

Two decisions of a sensor unit's firmware that need no hardware: what to do about the
channel to its node now, and whether its watchdog may be fed. See the workspace
[README](../README.md). Part of backlog item B-2 of
[`SPECTRUM_AWARE_BACKLOG.md`](../../../docs/roadmap/SPECTRUM_AWARE_BACKLOG.md); the
program that uses it is
[`unit-firmware`](../../../tools/build/htp-probe/unit-firmware/README.md).

```rust
match link.step(now_us, random) {
    Step::Ask => { /* start a handshake; link.failed(..) if that cannot be done */ }
    Step::Closed(_) => { /* wipe the keys and stop sending */ }
    Step::Nothing => {}
}
link.answered(now_us);   // the handshake is complete
link.heard(now_us);      // an authentic datagram came
link.refused();          // one came that did not open

watch.done(STAGE, now_us);
if watch.may_feed(now_us) { /* feed the hardware watchdog */ }
```

| Rule | Why |
|---|---|
| A call without an answer is repeated after a wait that doubles up to a limit; half of each wait is drawn by lot | The units of a node that restarts do not all call at once |
| An open channel on which nothing authentic came for a set time is given up, and the next step calls again | A node that restarted knows no channel and cannot say so |
| A datagram that does not open is counted and changes nothing | Anybody on the wire can send one. If it closed the channel, one forged datagram would silence the unit |
| A stage of the main loop that was late once stays late | A firmware that hung is restarted, not excused |

The tests show each time to the microsecond, and a unit (`sensor-unit`) and its node
(`sensor-ingest`) through 300 simulated seconds in which the node is gone for 30: the unit
makes between 3 and 8 calls in the break, is heard again, and every observation is sent,
dropped or still held, with the node's count of missing records equal to what was sent into
the silence.

## Limits

- **No time in it is measured.** All are the caller's to state, and there is no default.
- It holds no key, computes no handshake and touches no watchdog.
- What the unit sends between the node going away and the silence being noticed is lost.
