# Kernel request: what a connection's path needs

- **To:** the owner of `os/kernel` (HomePods).
- **From:** the Mission Control session, for [follow-the-packet.md](follow-the-packet.md).
- **Date:** 2026-12-29, K8 added and K6 withdrawn 2026-12-30, after the graph server went into the shipping image (#3343). Line numbers checked against `main` at `97f02fba4`, those of K8 at `a7150a205`. Part 6 of K8 added the same day, read at `be233b0e9`, and changed after the page learned to read the clock from `/api/graph`.
- **Status:** Answered by the kernel side on 2026-12-30, see the table below. Nothing of it was in `main` when this was written. No kernel file is changed by this document.
- **Aligned with** K-NIR's review (#3312, ADR 0089 A6.3b and A6.3c in #3314) and the Conductor's KR-15.

The page works without any of this and says "not reported" where a field is missing. Each item is independent.

## The kernel side's answer, 2026-12-30

"Built" means built on the kernel side and waiting for its tests and its pull request. It is not in `main` yet, so the page cannot count on
it, and nothing here is a statement about a shipped image.

| Item | Answer | What the page does with it |
|---|---|---|
| K2 | Built: `proto` and `src_port` on `/api/detections`. IPv4 only. Not in rows restored after a restart, so a missing key means "not said". The port is there only when the detection is about the sender of the frame. No `flow`. `proto` is a word, as on `/api/flows`. `src_port` is the row's port, so a join by device, protocol and port finds the right row: exact for the row, not for the destination | Done in the twentieth pass, against the source of #3441: joined by device, protocol and port, with the destination compared. TCP or UDP without a port is joined to nothing, a ping to a ping. The join stays Inferred |
| K6, the rest | Built: `truncated` on `/api/evidence/graph`, true or false | Ready: the page takes the device's word where the answer carries one, and reads the lengths where it does not |
| K8 part 3 | Built: the rule node leaves out addresses that do not exist | Read in the source of #3441: such a rule links no address at all, so the page goes on offering no linked evidence from a detection that names no address. There is none to show |
| K8 part 5 | Built: `others` is null, with the note "this detection names no device of this network" | Ready: the card says "nothing was looked up" whenever no device is named, whatever numbers come with it |
| K8 part 6 | Built: `now_s` in the answers of `/api/graph/explain` and `/api/graph/walk` | Ready since #3354: the card takes `now_s` and then leaves out its request to `/api/graph` |
| K7 | Built (#3441): `GET /api/graph/users?address=`, the devices that connected to an address or asked for a name it was reached under | Read by the kernel side's own change (#3449): a button under each address of the network history card, "Which devices used this address?". The trace page shows that card, so it has the answer too |
| K1 and K4 | Agreed. They touch the packet loop's table, so they come together with a run on the CM5 | Stage P2 waits for them |
| K3 and K5 | Answered. The frame that makes a row has passed every check, so no row exists for a frame that was refused. But a row does not mean "allowed": a site refused by its name in HTTPS, or anything refused while it runs, keeps its row; a packet that could not be sent has a row with its bytes; and one port of a device to several places is one row. An honest "allowed" needs a mark for "refused after it began" and one for "not sent", and a path per connection needs a row per connection. Both go with K1 and K4 into one speed test on the CM5. No date | Done in the tenth pass: the page says "let through at first", "counted before sending" and "No answer seen", and no longer "checks passed", "handed out" or "sent" |
| K8 parts 1, 2 and 4 | Right as described. They change what is kept over a restart, so they need a design first | The page keeps its ways round them |

**New on the kernel side, not asked for here:** `POST /api/graph/forget` with `mac=…`, by which the owner erases what the evidence graph holds of
one device; `graph_forget` in `/api/capabilities` says that it is there. K-NIR asked for it and builds the button. The trace page stays
read-only, so the button does not belong on it. After an erase the network history card has nothing for that device, and says so in the
device's own sentence.

| Order | Item | Why there |
|---|---|---|
| 1 | **K2**, protocol, source port and connection of a detection | K-NIR: it helps the graph most. A guessed join becomes a seen one. It also touches the record that HSDE takes in (KR-15, question 3), so both are better decided once |
| 2 | **K1**, facts already held on `/api/flows` | The most for the least: every value is already in the NAT table |
| 3 | **K7**, who else used this address or name | The graph server is in the image now (#3343), so only the route is missing |
| 4 | **K8**, sources and numbers that mean the same tomorrow | The page has a way round each part, but no page can bring the address back |
| 5 | K3, K4, K5 | Each closes one gap in the picture |
| Last | K6, what is left of it | One flag, see there |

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

With `proto` and `src_port` alone the page can find the connection by itself, exactly, while it is listed. So if room is short, `flow`
can go.

This grows a record that is also sealed and restored across restarts. If the record cannot grow, keep the three
values for the RAM ring only and leave them out of restored rows. The page treats a missing key as "not reported".

## K3. "Allowed", said by the device

A NAT row exists only after the checks in `apcore.rs` have passed. The page may only conclude that, so it draws
it as Inferred. A constant `"decision":"allowed"` on a `/api/flows` row makes the device the one who says it.
Please confirm first that no path creates a row for a frame that is then refused.

## K4. A send that failed

`nat_tx_fail` is one total. One bit per mapping, set where the total is counted (`apcore.rs:429` and `:508`),
would let the page end a journey at "not sent" instead of "counted before sending" ("handed out", when this was written).

## K5. One path per connection

`GET /api/flows/<id>/path`, returning `hookprobe.path/1` (section 3.3 of the design), rendered on demand from
the NAT row, the policy names and the interface names. No new storage. Stated as `"flow_path": true` at the top of
`/api/capabilities`, so the page asks only a build that has it.

## K6. When `/api/evidence/graph` cut a list

**The larger part is withdrawn.** We asked for class, confidence and time on this route's edges only for as long as the graph routes did not ship.
They do since #3343, and they carry class, confidence and the last time.

One small part is worth having still: the answer cuts its lists without a word, 8 rules and 8 targets for an address (`path_parts`),
16 addresses for a rule (`render_graph`). A `"truncated":true` when a list was cut lets the page say "this is all" or "there is more".
Today it can only say that there may be more. The page asks this route once for each item the operator opens.

## K7. Who else used this address or name

`GET /api/graph/users`, beside the walk route, over `CMD_USERS` (graph server format 0.11, #3314). It is K-NIR's proposal, and we second it.

- **Both questions in one answer:** the address, and the name it was reached under, each with its devices, first and last time and count. By
  address alone the page would say "only this device" in 34 % of the cases where another device had asked for the name.
- Which name belongs to the address is known to the device and not to the page, so please resolve it there, and say of each name whether it
  was said or joined (D2).
- Devices as `/api/devices` names them, not as slots. A device whose lease is younger than the record is not named, as in A4.
- Stated as `"graph_users": true` in `/api/capabilities`, like `graph_explain`.

## K8. Sources and numbers that mean the same tomorrow

Six small parts, each useful alone. The page works around all of them today.

1. **The address of an IPv6 source.** `src_ip` carries a number of the kernel's own that looks like an address: 240.0.0.0/5 for an internet
   source, 248.0.0.0/5 for a device that uses IPv6 only (`v6_peer`, `v6_only` in `srckey.rs`). Nobody can look such an address up. The page now
   says "IPv6 source no. N". Wanted: the address, or its /64 if the full one is not to be kept, and `src_ipv6: true` for both kinds, so that a
   reader does not have to know the ranges. An empty `src_ip` with a separate key for the number would be the clearest.
2. **`src_device` after a restart.** A restored row of an IPv6-only device has lost its hardware address (`V6ONLY` lives in memory), so the
   device becomes a number that nothing else on the page knows.
3. **The rule node of `/api/evidence/graph`.** `render_graph` lists the sources of every detection of a rule. For rules whose source field is
   not an address (`rulecat::src_is_mac_hash`) those are addresses that do not exist. `path_parts` leaves them out already; please do the same
   there. Until then the page does not ask for these rules.
4. **Detection numbers.** `next_seq` starts at 0 again with each start, and restored rows are numbered afresh, so `det:heqk:5` in a saved link
   is another detection tomorrow. The page finds the record by its time and its facts. A number that goes on counting, or a boot number
   inside the id, would make the id enough. `/api/graph/explain?det=` takes the same number and has the same trouble.

5. **When `/api/graph/explain` looked nothing up.** For a source that the device cannot name (on the internet, or a record older than every
   lease) the graph is not asked, and the answer is `total` 0, `others` 0 and "no network history kept for this period" (`render_explain`). That
   reads as if somebody had looked. The page tells it by `device` being null. Wanted: `others` null in that case, and a note of its own, for example
   "this detection names no device of this network".
6. **The clock of `last_s`.** `last_s` counts seconds since the device started (`graphfeed::now_s`, the tick counter), not the time of day. The
   answers of `/api/graph/explain` and `/api/graph/walk` do not say what that clock shows now; only `/api/graph` does (`feed.since_s`). So a
   reader cannot say "last 5 minutes ago" from one answer. The page asks `/api/graph` as well, one request more for each reading that has a
   time to show, and that route makes three calls to the graph server for numbers the page does not use. Wanted: `now_s` in both answers. The
   page takes it already when it is there, and then leaves the second request out.

**Not a request, a fact for every reader of these answers:** a record of the kind `tcp`, `udp` or `many_*` is a connection started, not a
connection made. The feed counts a client's SYN, or the first packet of a UDP flow after 120 s of silence, before the decision on the frame
(`graphfeed::frame`, called before the IDS in `main.rs`). A start that was blocked or never answered counts too, and so does a SYN sent again.
The page said "connected" until 2026-12-30 and says "started a connection" now. `count` stops at 65,535.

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
4. On a CM5, by the kernel side, which has the device: the packet loop's worst time before and after K1 and K4. No result from QEMU stands in for this.

## Questions for you

1. Can `via` be read from the row, or is it only known where the frame leaves?
2. Is a tunnelled connection's row told apart from a WAN one?
3. Is there any record of traffic between two inside devices that could be served as a connection?
