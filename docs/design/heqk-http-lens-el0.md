<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Design note: an observe-only EL0 HTTP lens (Neuro H1–H5)

**Status:** proposed (kernel architect, 2026-12-01). It needs a G46-style review before any shipping flavour takes it.
**Inputs:** Neuro doc 64 (rules H1–H5, measured on the lab and on UNSW home traffic), doc 65 §2 (fit against the rule
plane), doc 66 (the lens parameters measured offline: port selection, request cut, rate cap; adopted 2026-12-02), the
kernel answer of 2026-12-01 in `heqk-conductor-kernel-requests-response.md`.

## Why an EL0 lens

Doc 65 §2 shows that none of H1–H5 fits the EL1 rule plane:
- the BPF rules jump forward only;
- they keep no state across packets;
- `payload_match` is an exact compare against a compiled-in table.

H1 (exploit signatures) and H3 (attack-tool User-Agent) need a bounded substring search, with `%XX` decoding and ASCII
case folding. H2, H4 and H5 need state per (source, server) over 60 s and 10 minutes, with each response status paired
to its request. A search engine and a flow table don't belong in EL1. They belong in an isolated EL0 server, as with
DNS parsing (`el0-lansvc`).

## Scope

- **Observe-only.** The lens raises alerts; it never drops (ADR 0023). An alert goes through the existing event path,
  with a new rule-id range for H1–H5.
- **Plaintext HTTP only**, on **any TCP port**, chosen by the payload predicate below. There is no port list: doc 66
  measured that the list 80/8080/8000/8888 catches only 2 of 18 lab scanner sessions and 29.7% of home plaintext-HTTP
  requests (UPnP/SOAP on 49152–49154 and 5000, application servers on 3000 and 8983). The rate cap bounds the cost.
  HTTPS is out of scope by construction. The LLM-agent class is deferred to a behavioural/TLS lens (doc 64 §9).
- **LAN clients and WAN servers in both directions**, as the classify path sees them. The lens judges flows; it is not
  told about owners or devices beyond the source address and MAC the event path already carries.

## The kernel side (the only EL1 change)

1. **Selection** in the classify path (after the verdict, so it can never change one). A TCP segment on any port
   whose payload starts with an HTTP method token is a *request head*. A segment from the server whose payload starts
   with `HTTP/1.` is a *response status line*.
2. **The bounded copy-out:**
   - **Request:** at most the first **512 B** of the segment (doc 65: at least 99.4 % of raw signature hits; doc 66: no
     incident lost at 512 B).
   - **Response:** the status line only, at most **64 B**.
   - **One record per request or response:** `{flow key (src, dst, ports), direction, ts, len, bytes}`.
   - Bodies, later segments of a request, and any reassembly are out of scope.
3. **A fixed ring** of N records (e.g. 256 × 600 B ≈ 150 KiB, static, no heap), drained by the lens in one bounded
   excursion per AP-loop tick, like `lansvc::call`. The kernel re-checks every length the server reports (H4c pattern).
4. **The rate cap** (fail-open for the network, fail-closed for privacy), as doc 66 measured:
   - **Requests only** are capped: at most **R = 512** request records per second in total (R ≥ 256 is the floor;
     at 512 homes lose 0.14% of requests with 0 incidents), and R / 8 per source.
   - **Sampled, not first-N:** inside a source's per-second budget, admit the first half, then every 8th request.
     First-N hides the fastest scanners (path brute force and ffuf vanished in the dropped tail at every R tried).
   - **Every admitted request's response status line is copied** (64 B at most), uncapped. Capping responses makes
     admitted requests look unanswered, which H5 counts as errors (a false alert on a home printer at R = 64).
     Responses to requests that were not admitted are not copied.
   - Over the cap, records are dropped and counted, never queued. **Being over the cap is not evidence**: a benign
     Wemo switch sustains 172 requests/s on one path; H2's path diversity separates scanners from polling devices.
   - Under `inspshed` pressure (ADR 0067 D8) the copy-out is paused first, like the other observers.
5. **A feature flag** `httplens` (bench-only until reviewed), so shipping bytes stay identical until it's adopted.

## The EL0 side

- **A new server `el0-httplens`:** no_std, fixed buffers, its own address space, supervisor restart (H1 journal).
- **The pack:** H1–H5 patterns and thresholds come as a **signed rule pack**, verified by the kernel before the
  server sees it. The server can't load anything else.
- **State:** a fixed-size flow table keyed on (source, server), with 60 s and 10-minute windows. Request and status
  are paired per connection key. LRU eviction when full is counted, never silent.
- **Output:** one alert line per incident (source, server, 10-minute window), as doc 64 defines an incident.

## Matching rules after Neuro docs 95 and 96 (R-W1 to R-W5, 2026-12-08)

Doc 95 replayed doc 64's web rules on CIC-IDS2017 (held out). They caught the real SQL injection and XSS but raised
228 incidents on the benign Monday against a bar of 3, almost all from H1's `cmdi` and `rce_misc` signatures. Neuro
says the pack is **not ready** for this lens yet. The design takes the four requests in, so the pack format and
the server enforce them and no pack can bypass them:

- **R-W1, where a signature may match.** H1 signatures match only on the request target: the path and the query
  string, after `%XX` decoding and ASCII case folding. They never match on header values (Cookie, User-Agent,
  Accept, Referer). H3, the attack-tool User-Agent rule, stays a separate rule with its own exact-token list. The
  request body is out of this note's scope (below), so R-W1's "body" part waits for a later note.
- **R-W2, word boundaries.** A command token (`id`, `cat`, `wget`, `curl`, `sh`, ...) matches only between
  boundaries: start or end of the field, or one of `/ ? & = ; | $ ( )`, a backslash, a backtick or a space. The pack marks such tokens; the
  matcher has no unbounded substring mode for them.
- **R-W3, no match across fields.** The matcher has no `.*`. A pattern is a short sequence of literals with bounded
  gaps (at most N bytes, N in the pack, capped by the server), and a gap never crosses a header line or the
  path/query boundary.
- **R-W4, login brute force.** A new rule H6: per (source, server), failed logins over a window: an authentication
  status (401, or 403 to a `POST`) on a login-shaped path or a `WWW-Authenticate` challenge, counted in the 60 s and
  10-minute windows the flow table already keeps. The thresholds come from Neuro's measurement and ship in the pack.
  This overlaps rule 124 (brute force on a login service, L4 counts), which sees non-HTTP logins; H6 adds HTTP form
  and basic-auth logins, which 124 cannot tell from browsing.
- **R-W5, XSS needs a tag context (doc 96).** With R-W1 to R-W3, doc 96 cut the benign incidents on unread
  CIC-IDS2017 days by 95 % (593 to 31). The rest, 8, 17 and 6 a day, came from the XSS signature matching
  `javascript:` or an `on...=` handler inside a URL parameter. After decoding, an XSS signature fires only in a
  tag context: a `<` followed by a tag name (letters, then a space, `/` or `>`) in the same field. An `on...=`
  handler counts only inside such an open tag, before its `>`. A bare `javascript:` or `on...=` in a parameter
  matches nothing. Decoding runs once (`%XX`, then `&lt;`/`&#60;`/`&#x3c;` for `<`), so a `<` encoded twice does
  not open a tag. The pack marks XSS signatures as tag-context, so a pack cannot leave the check out.

**Gate additions:** `[P-httplens]` adds Neuro's doc 95 benign Monday as a replay (the bar: at most 3 incidents), a
header-only payload that matches nothing (R-W1), boundary negatives such as `identity` and `category` (R-W2), a
cross-header pattern that must not match (R-W3), a login brute-force replay that trips H6 (R-W4), and for R-W5 a
`?next=javascript:...` and a `?q=onload=1` that match nothing, while `?q=<svg onload=...>` and its `%3C`/`&lt;`
forms match.

**Status:** the note stays *proposed*. The lens is built when Neuro marks a revised pack ready under these rules.

## Neuro's GO for v5, and what changed in this design (2026-12-09)

Neuro marked v5 ready for an observe-only **bench** lens (doc 97 PASS, #2206; relayed in `WORKER_CORE_SYNC.md`
2026-12-09), the operator said go for the bench only, and the condition is **parity before any bench look**: the lens
must reproduce v5's counts on the dev data exactly (doc 64 lab, 16 groups: 17 incidents; lab benign: 0; UNSW dev
half: 0). A mismatch is a transcription bug, not a rule change. That overrides three choices above:

- **The patterns are v5's own, not a literal-gap pack.** Parity needs Python's regex semantics (`[^>]*?`,
  `/cgi-bin/\S*`, `/\*.*?\*/` within a line, the R-W2 lookahead). `hal::httplens::re` is a Pike VM (an NFA
  simulation: time linear in text × program, no backtracking, so no request can make it run long) that reads the
  patterns unchanged, with Python's bytes-mode meaning of `\s \w \b . $` and ASCII case folding. R-W3 holds through
  the patterns themselves: no DOTALL, so nothing matches across lines. Neuro said there is no signed-pack form yet;
  the pack format and its signing stay the kernel's, for after parity.
- **The first segment's parameter body is scanned** (R-W1 as v5 implements it: form-urlencoded or JSON only).
- **No 512-byte cut.** v5 reads the head and the body of the first segment, up to 4096 B each. On the AP path one TCP
  segment is at most one MSS (≤ 1460 B), so the copy-out takes the whole first segment and nothing changes.

**Where it lives:**
- `hal::httplens` (feature `httplens`): the per-message analysis (request predicate, head/body split, target and
  path, `%XX` decoding, the eight H1 signatures, H3, H4's sensitive paths, H6's credential values, the response
  class).
- `tools/build/httplens-parity`: the same analysis over pcap/pcapng with v5's windows and incidents. It prints
  `http_rules_v5.py`'s JSON line, for Neuro to run on the dev data, which is not on the kernel's build host.
- **Local equality, in CI (`tools/ci/gates.sh`):** v5's own objects against the Rust side. `check/req_fuzz.py`
  compares 20,000 generated requests one by one (200,000 run locally across four seeds: 0 mismatches). Then
  `check/pcap_corpus.py` compares 13 scenarios × 5 file formats, with and without `--before-day`, file by file. The
  scenarios cover every window rule at and just under its threshold, VLAN, QinQ, IPv6, padding and keep-alive
  (130 runs: 0 mismatches; 260 with `--bounded`).

**The device's windows (step 2a):** `hal::httplens::agg` holds v5's windows and incidents in fixed memory
(about 85 KiB). It is fed one record per request (signature bits, path hashes, credential hashes, never request
bytes) and one class per response. Distinct sets stop at the rule's threshold, a minute closes two minutes after
it ends (a 10-minute window, two windows after), and every table overflow is counted. `httplens-parity --bounded`
prints v5's line from it, and the CI corpus compares that too (260 runs, 0 mismatches).

**The bench lens (step 2b, feature `httplens`, in shipping_guard FORBIDDEN):**
- **Tap:** the IDS entry points (`packet::verdict`: LAN-side and unscoped frames, WAN-side IPv6) and the de-NATed
  IPv4 inbound frame (beside `rules::scan_response_hook`). v5's frame parser (`agg::parse_frame`) and two prefix
  checks run there; a request's payload is copied into a 16-entry queue at most 64 requests/s (token bucket); a
  response is queued as its class. Nothing else runs on the forwarding path.
- **EL0:** the AP loop drains up to 4 requests per pass into `el0-httplens` (`hal::httplensabi`), one bounded
  excursion each, in its own address space. On the CM5 that space has a third 2 MiB window block, compiled in only
  with `httplens` (`mmu_cm5::AS_WINDOW`; the global window and every shipping build are unchanged). The server
  keeps the compiled patterns in .bss and returns a fixed record of hashes; the queue slot and the shared page are
  zeroed after each call. A fault or timeout resets the server and the request counts as unanalysed.
- **Windows:** `hal::httplens::agg` in the kernel (monotonic clock; device-days = distinct source × 24 h since boot).
- **Shown:** `/api/health` `httplens`: requests, responses, sources, device-days, analysed / unanalysed / skipped
  (rate, full), server faults and restarts, table overflows. **No alert or incident counts** until the
  pre-registration and the operator's go.
- **Gate:** `[P-httplens]` (`HEQK_VALIDATE_FEATX=httplens`).

**Next (bench, after Neuro's parity):** the kernel copy-out and the EL0 server as above, with the bench feature
`httplens`. Until the criterion-2 pre-registration is merged and the operator says go, the bench lens reports what it
saw (requests, sources, device-days) and **withholds its alert counts**.

## Privacy

- The bytes are users' traffic. They stay on the device, inside the lens's address space, and are never written to
  storage or exported.
- Only the alert (rule, source, server, rule-specific evidence such as the matched pattern id or counts) leaves the
  lens.
- The owner can switch the lens off, and the capabilities API reports whether it runs.
- The G46 review covers: the selection predicate (could it copy anything other than an HTTP head?), the length
  bounds, the ring overwrite semantics, and that no copy-out happens with the feature off.

## Gates

- **QEMU `[P-httplens]`:**
  - the lab scanner corpus (nuclei, nikto, ffuf, sqlmap, path brute force, Log4Shell) trips H1–H5 as doc 64 measured;
  - a benign browsing replay gives 0 incidents, including a **real browser's plaintext bursts** (doc 66: the lab's
    benign clients are sequential, so a browser replay is required);
  - the fastest lab scanners (path brute force, ffuf) still trip their rules under the sampled cap;
  - a non-HTTP payload on any port (80 included) is never copied;
  - the rate cap drops and counts;
  - a server crash is contained and restarted;
  - the feature off means no copy-out.
- **detbench:** H1–H5 on the existing corpus. No benign drops (none possible: observe-only), and the incident count on
  benign labels is reported.
- **Metal:** a bench slot with one client running a scanner against a WAN HTTP server, plus the copy-out cost on the AP
  loop (the g2 perf ratchet).

## Not in this note

TLS/JA4 behavioural lenses, HTTP/2, request bodies, and anything that blocks.
