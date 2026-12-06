# The lease line through the console ring (CM5, 2026-12-07)

Bench CM5, shipping flavour without `neuro`, with `idle-deep` and `ctl-kick-fast` (branch of #2057 plus this change).
One hour, a throughput run every 5 minutes.

With `conring` a console write outside the status block first writes out what the ring still holds. The DHCP lease
line (`[P11-AP3] PASS - client ... leased`) is printed on every renewal; when it met a status block still in the ring
it held the AP loop 300-480 ms. In the hour of #2057 that was 3 of the 5 remaining gaps (each right at a lease line).
The line now goes into the ring like the status block. Order is kept; nothing is dropped.

| one hour | main (2026-12-05) | #2057 | this change on top |
|---|---|---|---|
| windows with a loop gap of 100 ms or more | 34 of 716 | 5 of 714 | **1 of 714** |
| lease lines printed in the hour | - | 24 | 24 |
| throughput runs at 96 Mbps or more | - | 12 of 12 (101.3 - 107.0) | 12 of 12 (104.4 - 108.1) |
| console ring full | 0 | 0 | 0 |
| worker cores answering | - | 714 of 714 | 714 of 714 |

- The one gap left is in the WAN drain, 175 ms, once in the hour; the hour of #2057 had the same one (176 ms). Open.
- This changes `conring`, which ships: a lease line printed just before a hang would be in the ring, not on the
  wire. The paths that end in a reset (panic, fatal exception, self-heal) flush the ring first; a silent hang does
  not. Event lines other than this one stay direct.
- No fault, no fallback, no panic.
