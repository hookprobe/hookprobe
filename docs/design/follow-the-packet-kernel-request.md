# Kernel request: what a connection's path needs

- **To:** the owner of `os/kernel` (HomePods).
- **From:** the Mission Control session, for [follow-the-packet.md](follow-the-packet.md).
- **Date:** 2026-12-29, against `main` at `e76ad0221`.
- **Status:** Request. Not agreed, not started. No kernel file is changed on this branch.

The page works without any of this and says "not reported" where a field is missing. Each item is
independent. K1 gives the most for the least: every value is already in the NAT table.

## K1. Four facts already held, on `/api/flows`

Add to each row of `render_flows` (`mcstate.rs:895`). New keys only; no key changes.

| Key | Value | Held in |
|---|---|---|
| `last` | Epoch seconds of the last packet, either way | `FlowView.last` |
| `answer` | `"none"`, `"synack"`, `"rst_in"`, `"rst_out"` for TCP, absent otherwise | `FlowView.tcp` |
| `in_if` | The inside link's name, for example `"wifi"` or `"lan"` | `Entry.in_if`, not in `FlowView` yet |
| `nat` | `{"ip":"…","port":N,"via":"wan"}`, `via` being `"wan"`, `"mgmt"` or `"tunnel"` | `Entry.wan` and the slot. Please confirm `via` can be told from the row |

Also useful in the same change: `"remotes":N`, how many addresses the mapping has sent to. With `N` = 1 the
page can say the answer came from this destination. With more it cannot. And `"redirected":true` on a DNS row whose
`dst_ip` is this gateway's own resolver (`dnat_to`), because the device asked another server.

## K2. The connection behind a detection

`Det` (`mcstate.rs:114`) has no protocol and no source port, so a detection cannot be tied to a connection.
Wanted on a detection row: `proto`, `src_port`, and `flow` (the `/api/flows` id) when a mapping exists.

This grows a record that is also sealed and restored across restarts. If the record cannot grow, keep the three
values for the RAM ring only and leave them out of restored rows. The page treats a missing key as "not reported".

## K3. "Allowed", said by the device

A NAT row exists only after the checks in `apcore.rs` have passed. The page may only conclude that, so it draws
it as Inferred. A constant `"decision":"allowed"` on a `/api/flows` row makes the device the one who says it.
Please confirm first that no path creates a row for a frame that is then refused.

## K4. A send that failed

`nat_tx_fail` is one total. One bit per mapping, set where the total is counted (`apcore.rs:429` and `:508`),
would let the page end a journey at "not sent" instead of "handed out".

## K5. One path per connection

`GET /api/flows/<id>/path`, returning `hookprobe.path/1` (section 3.3 of the design), rendered on demand from
the NAT row, the policy names and the interface names. No new storage. Stated as `"flow_path": true` at the top of
`/api/capabilities`, so the page asks only a build that has it.

## K6. Class, confidence and time on `/api/evidence/graph` edges

`path_json` (`mcstate.rs:1088`) writes `src`, `type`, `dst`. Adding `class`, `confidence_permille` and `ts` gives
the shipping graph the same words the bench routes already use (`graphhost.rs:413`).

## Conditions we ask for on all of them

- Nothing new in the packet loop beyond a field store already on that path. No allocation, no lock, no log line.
- No change to any verdict, and no change to what is forwarded.
- Same sign-in as the route has today.
- Bounded answers that fit the existing scratch buffer, and a flag when rows are cut.
- No payload bytes, no names from inside TLS beyond what `/api/tls` serves.
- Off in the shipping image until the operator approves, if you judge any of it to be more than a field.

## How we would accept it

1. Host tests: a row with and without each new key; a reset connection; a full table of 256 rows still fits.
2. The ADR 0023 separation matrix is unchanged.
3. `os/kernel/validate.sh` in QEMU, then `os/kernel/tools/mc-e2e.sh`.
4. On a CM5, with the operator: the packet loop's worst time before and after K1 and K4. No result from QEMU stands in for this.

## Questions for you

1. Can `via` be read from the row, or is it only known where the frame leaves?
2. Is a tunnelled connection's row told apart from a WAN one?
3. Is there any record of traffic between two inside devices that could be served as a connection?
