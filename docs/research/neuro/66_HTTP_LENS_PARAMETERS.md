# 66: Parameters for the EL0 HTTP lens: port list, cut length, rate cap

**Status:** descriptive sizing (2026-12-02). No gate. This is input to HomePods' G46-style review of
`docs/design/heqk-http-lens-el0.md` (#1858).

**Why.** HomePods adopted the doc 64 rules H1–H5 in direction, as an observe-only EL0 HTTP lens fed by a bounded
copy-out (#1857, #1858). The design note fixes three parameters that doc 64 never measured:

| Parameter | Design note value |
|---|---|
| Port list | 80, 8080, 8000, 8888 |
| Request cut | the first 512 B of the request segment |
| Rate cap | at most R records/s in total and R/8 per source; records over the cap are dropped and counted |

This doc measures what each parameter costs, on the data Neuro already holds.

**Tool.** `lab/http_lens_sim.py` runs the frozen v3 rules (`http_rules_v3.py`, unchanged) on only what the lens would
see. Its `base` configuration reproduces v3's incident count exactly on all 30 lab captures checked. The sampled-cap
variant was revised once during this sizing (§1.3): the first version also capped responses. Both are reported.

**Data:**

| Set | Status | Use here |
|---|---|---|
| Lab captures (doc 64) | self-generated | dev scanners (nuclei, nuclei-cves, sqlmap, path brute force, Log4Shell), held-out tools (nikto, ffuf), the LLM agents, benign clients |
| UNSW-IoTraffic, 27 home devices, both halves | spent; evaluation only | read again for this sizing, which is a further, disclosed look. Nothing was tuned on it. |

Only aggregates are published.

## 1. Results

### 1.1 Cut length: 512 B costs nothing

Sessions with an incident, out of all sessions:

| Group | Full head (4,096 B) | 512 B cut |
|---|---|---|
| Lab scanners | 9/18 | 9/18 |
| Lab held-out tools | 5/6 | 5/6 |
| LLM agents | 3/9 | 3/9 |
| Lab benign | 0/9 | 0/9 |

Home traffic gives 0 incidents either way. This matches doc 65 §3.2: raw signature hits end within 512 B of the payload start in ≥ 99.4% of cases.

### 1.2 Port list: the default list misses most of the attack surface

**In the lab** (512 B cut, no cap):

| Group | All ports | Ports 80/8080/8000/8888 |
|---|---|---|
| Lab scanners | 9/18 | **2/18** |
| Lab held-out tools | 5/6 | **2/6** |
| LLM agents | 3/9 | **1/9** |

The lab's application servers run on 3000 (Node.js) and 8983 (Solr). Both are typical self-hosted ports, and the
default list drops both.

**In homes** (UNSW, 27 devices, 709,086 plaintext-HTTP requests), only **29.7%** were on the default ports:

| Server port | Requests | Who |
|---|---|---|
| 49152 | 270,080 | UPnP/SOAP control: Belkin Wemo switch and motion sensor, Belkin and Samsung cameras, photo frame |
| 80 | 210,576 | most devices; the Philips Hue bridge alone 135,544 |
| 49153 | 137,487 | UPnP (Wemo) |
| 5000 | 71,422 | UPnP (Belkin) |
| 49154 | 16,507 | UPnP |
| 2869, 3910, 8008, 3911, 631, 5357, … | < 1,000 each | Windows SSDP/UPnP, printer services, cast, IPP |

**Why it matters.** Home LAN HTTP is mostly UPnP/SOAP on high ports. That is a classic IoT exploitation surface:
command injection in UPnP SOAP actions and device-control endpoints.

**Advice:** select by payload, not by port. The design note's selection predicate already requires the payload to
start with an HTTP method token (a request) or `HTTP/1.` (a response). That predicate alone identifies plaintext
HTTP on any TCP port, and the rate cap bounds the cost. If a port list is kept for cost reasons, it needs at least:
- 80, 8080, 8000, 8888;
- 3000, 5000, 8008, 8443-plaintext proxies, 8983, 9000;
- 49152–49154.

Even that misses whatever the next device uses.

### 1.3 Rate cap: "first R/8 per second" hides the fastest scanners; a sampled cap with paired responses keeps them

The design note caps *records*, which means requests and responses alike, at R/s in total and R/8 per source. Three
variants were run in the lab (all ports, 512 B cut). The table shows sessions with an incident:

| R (per-source budget) | First-N, responses capped: scanners | tools | Sampled, responses paired: scanners | tools |
|---|---|---|---|---|
| none | 9/18 | 5/6 | 9/18 | 5/6 |
| 512 (64/s) | 8/18 | 5/6 | **9/18** | **5/6** |
| 256 (32/s) | 8/18 | 5/6 | **9/18** | **5/6** |
| 128 (16/s) | 8/18 | 4/6 | 8/18 | 5/6 |
| 64 (8/s) | 8/18 | 4/6 | 8/18 | 4/6 |

The LLM agents stay at 3/9 and lab benign at 0/9 in every row. The agents send about one request per second, so no
cap touches them.

**First-N loses the fastest scanners.** A fast scanner sends hundreds to thousands of requests per second: path brute
force peaks at 258/s, ffuf at about 100/s, nikto up to 1,727/s, nuclei 140–158/s. A first-N cap keeps only the first
R/8 records of each second, so the requests that carry the signatures and the sensitive paths fall into the dropped
tail. The path brute force and ffuf sessions against Juice Shop vanish this way, at every budget tried.

**Sampling keeps them.** Admit the first half of a source's per-second budget, then every 8th request until the budget
is spent. The total stays within the same budget, but each second keeps a spread of the burst's paths. At R ≥ 256 this
restores every lost session. Below that, sampling no longer keeps enough of a burst.

**Responses must be paired, not capped.** In the first sampled run the cap applied to responses too. The status line
of an admitted request was sometimes dropped, so the lens saw that request as unanswered, and H5 counts unanswered as
an error. That artifact did two things:
- **It made a false alert in homes.** At R = 64 the HP printer's ordinary traffic tripped H5.
- **It flattered the low budgets in the lab.** Sampled R = 128 and 64 seemed to catch every session; with responses
  paired they do not.

**Rule:** the status line (≤ 64 B) of every admitted request passes uncapped. Only requests are capped, so response
records stay bounded by the request budget. The corrected numbers are in the table above.

**Cost on homes** (UNSW, 709,086 requests; sampled with paired responses):

| R | Requests dropped | Incidents |
|---|---|---|
| 512 | 0.14% | 0 |
| 256 | 0.21% | 0 |
| 128 | 1.05% | 0 |
| 64 | 15.3% | 0 |

The first-N cap's figures are close: 0.13%, 0.22%, 0.94% and 14.0%.

**Home sources do burst.** The highest is a Belkin Wemo switch: 172 requests/s, 10 seconds at ≥ 64/s within one minute,
all on one path (`POST /upnp/control/basicevent`, UPnP event polling).

**"Over the cap" is not evidence on its own.** The Wemo switch would trip any rule of the form "a source exceeded its
per-source budget for N seconds". Path diversity is what separates a scanner (H2: ≥ 40 distinct paths in 60 s) from a
polling device (one path), and a sampled cap preserves that diversity.

**Advice:**
- Cap requests only, and pass the status line of every admitted request.
- Sample inside the per-source budget instead of taking the first N.
- Use R ≥ 256 (32/s per source); R = 512 costs homes 0.14% of requests.
- Keep counting the drops, as the note says. The count is useful context in an alert, but not a trigger.

## 2. What this does not cover

- **Real browsers.** The lab's benign clients are sequential curl. A browser loading a plaintext-HTTP page opens up to
  6 connections, and can briefly reach dozens of requests per second to one server. Rare in homes today, since most
  browsing is HTTPS, but not measured. A browser replay belongs in the `[P-httplens]` benign gate.
- **Other tools.** Only the scanners Neuro ran in the lab were measured.
- **HTTPS and HTTP/2** are out of scope by construction (design note).
- **The LLM-agent class** remains the doc 64 §9 bound: at 3/9, it is unchanged by any of these parameters.

## 3. Summary for the design review

| Parameter | Design note | Measured effect | Advice |
|---|---|---|---|
| Request cut | 512 B | no loss | keep 512 B |
| Port list | 80, 8080, 8000, 8888 | lab scanners 9 → 2 of 18; homes: 70% of HTTP on other ports (mostly UPnP) | select by payload predicate on any TCP port; or a much wider list |
| Rate cap | R/s total, R/8 per source, drop over cap (requests and responses) | first-N loses the fastest scanners at every R tried; capping responses makes requests look unanswered (a false H5 alert in homes) | cap requests only and pass each admitted request's status line; sample inside the per-source budget; R ≥ 256 (R = 512: 0.14% of home requests) |

**Files:** `lab/http_lens_sim.py` (SHA-256 `1f43e09acd218501…`).

## 4. Addendum: a real browser's plaintext bursts (2026-12-02)

HomePods adopted §3 into the design note (#1875) and added a browser-burst replay to the `[P-httplens]` benign gate.
Neuro produced that replay in the isolated lab (operator-approved 2026-12-02).

**The replay.**
- Image: `hplab/browser`, Alpine 3.20 Chromium 131.0.
- Each page is loaded by a fresh, cold-cache headless process, which is the worst case for bursts.
- Session: 20 minutes cycling through six pages: the DVWA login and setup pages, three Juice Shop single-page-app
  views, and the Solr admin UI.
- Capture: `lab.sh browse` (now in-tree), on the `--internal` lab network.
- Scoring: the same frozen tool (`http_lens_sim.py`, `1f43e09acd218501…`).

**Results:**

| Target | Requests | Peak requests/s (one source → one server) | Seconds at ≥ 32/s | Incidents (every configuration) |
|---|---|---|---|---|
| DVWA (port 80) | 90 | 7 | 0 | 0 |
| Juice Shop (port 3000) | 4,797 | 47 | 99 | 0 |
| Solr admin UI (port 8983) | 279 | 119 | 1 | 0 |

**What a real browser shows:**
- **0 incidents** in every configuration: full head, 512 B cut, first-N cap and sampled cap at R = 512 and 256.
  - Every asset in a page load answers 200, so H2 and H5 (which need ≥ 50% errors) cannot trip.
  - None of the requests carries a signature or a tool User-Agent.
- **A cold page load exceeds the per-source budget.** The adopted cap (R = 512, so 64/s per source) drops **13.0%**
  of the browser's 5,166 requests, with sampling. At the floor (R = 256, 32/s per source) it drops **45.4%**.
  - Dropped benign records cost no alerts.
  - They do thin the lens's view of a busy browsing source, so an attack sent by the same source during a page load
    is seen only in part.
  - That favours R = 512 over the floor.
- **The doc 66 conclusion holds.** Bursts are real (up to 119/s), so "over the cap" must never be evidence. The design
  note already says so.

**Limits of the replay:**
- A cold cache is the worst case; a warm browser re-fetches less.
- Only plaintext pages on the three lab targets were loaded; a page with many more assets bursts higher.
- One browser, Chromium.
