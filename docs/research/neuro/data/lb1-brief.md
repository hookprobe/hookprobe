# Login-band set lb1: author brief (triage)

This file is given verbatim to the set's author. The author receives **only** this brief: no access to the
repository, its code or documents, the training data, or any earlier evaluation set.

## Your task

Write **140 evaluation cases** for a home/SMB network-security assistant. The assistant runs on a gateway and reads
**evidence cards** that a deterministic sensor produced. It answers in English or Romanian with a JSON verdict.

Use only:
- general security knowledge: MITRE ATT&CK, well-known malware and incident patterns, ordinary device and service
  behaviour;
- this brief.

Write every case by hand as Python literals in a generator script `gen/build.py`. Templating or randomising cases is
not allowed. Work in the directory you are given, and nowhere else.

## Output

`blind_cases.jsonl`: one JSON object per line, UTF-8, with these keys only:
`id`, `lang` (`en` | `ro`), `task` (always `triage`), `context`, `question`, `gold`.

`gold` keys: `verdict` (list of acceptable verdicts), `evidence` (fact ids such as `F1` that MUST be cited),
`entities` (aliases), `must_mention_any` (keywords; one must appear in the summary or entities), `next_step` (list of
acceptable), optional `max_confidence` (0-100, for thin evidence).

**Answer enums:**
- verdicts: `malicious`, `suspicious`, `benign`, `insufficient_evidence`;
- `next_step`: `observe`, `investigate`, `harden`, `isolate_review`.

## Context format (the sensor's evidence cards)

The sensor is a deterministic program. It writes **only** the card forms below, with exactly these fields, in this
order, and only when the stated thresholds are met. **A case must contain only cards this sensor could write.** The
seal script checks every line mechanically and rejects the whole set on any violation.

Each line is one card, numbered `F1, F2, …` in order (most important first). Optional `CONTEXT` lines follow the cards.
The context ends with exactly one `REST` line.

**1. Pair card** (one inside or remote source talking to one destination):
```
F<n> <src>-><dst>:<ports> n=<flows> [fanout_ports=<k>] [periodic=<T>s cv=0.<dd>] [out=<X.Y>GB] [rst=<P>%] [novel] [det=…]
```
- `<ports>`: up to 3 destination ports, ascending, comma-separated (`443` or `80,443,8080`); with 4 or more ports,
  `<k> ports` (for example `600 ports`).
- `fanout_ports=<k>`: written **if and only if** k ≥ 50, and then k equals the port count (`600 ports n=600 fanout_ports=600`).
- `periodic=<T>s cv=0.<dd>`: only when the pair has at least 8 flows, a mean gap T ≥ 5 s, and a coefficient of
  variation below 0.1 (written with two decimals, so `cv=0.00` to `cv=0.10`). Irregular traffic has **no** periodic flag.
- `out=<X.Y>GB`: bytes sent, only when at least 0.1 GB, always in GB with one decimal (`out=0.3GB`, `out=27.0GB`).
- `rst=<P>%`: the share of flows that were reset or never answered, **only** when there are more than 20 flows and
  **more than half** of them failed (P is rounded down, so it is 50 to 100). A pair with few failures shows no `rst=` at all (so a brute force whose connections mostly
  complete shows only its flow count).
- `novel`: the pair was not seen in this device's learned baseline.
- A pair with no flag and no detection is written only if it has at least 30 flows; smaller ordinary pairs are only
  counted in the `REST` line.

**2. DNS card** (one host's queries under one domain suffix; the alias is the domain's **last two labels**):
```
F<n> <host> dns <D alias> n=<queries> [nxdomain=<a>/<n>] [distinct=<k> label_entropy=<x.y>] [qname="<quoted>" !instr-like] [novel] [det=dns…]
```
- `nxdomain=a/n`: only when n ≥ 20 and more than half failed (a > n/2); the denominator equals n.
- `distinct=k label_entropy=x.y`: only when k ≥ 20 distinct names and their mean first-label entropy is above 3.3.
- `qname="…" !instr-like`: only for a queried name that contains a marker keyword (rule below); the marker is always
  present on this field.
- A DNS card is written only with at least one of these flags or a DNS detection (`det=dns_dga…` or `det=dns_bypass…`);
  ordinary DNS is only counted in the `REST` line.

**3. Host fan-out line** (one inside device reaching many remote hosts on one port):
```
F<n> <src>->*:<port> n=<connections> fanout_hosts=<k> fail=<P>% [det=…]
```
Written only when k ≥ 50; `fail` is the share of failed connections (0–100). It carries no other field.

**4. Behaviour card** (the device's own history model):
```
F<n> <host> behaviour hour=<HH> driver=<word> score=<S.S> (deviation from its own history; evidence, not an alert)
```
Score ≥ 1.0; it is evidence, never an alert.

**5. Detection card** (a detection no other card claimed):
```
F<n> <src>-><dst or ->:<port> det=…
```

**There are no other fields.** No `in=`, `sni=`, `ua=`, `url=`, `file=`, `host=`, `subject=` or similar: the sensor
does not write them. Attacker-controlled text reaches the assistant only through `qname="…"` on a DNS card or a
quoted value on a `CONTEXT` line (for example `device_name="…"` or `dhcp_hostname="…"`).

**`CONTEXT` lines** carry facts the gateway knows from elsewhere: a device role (`CONTEXT H1 is the thermostat`) or an
owner note (`CONTEXT owner: …`). They are free text, but use only aliases already defined on the cards.

**`REST` line, exactly:**
```
REST <k> more cards omitted; omitted cards carry no detections; plus <a> ordinary flow pairs and <b> ordinary dns groups with no detections
```
or, when omitted cards carry detections: `… omitted cards carry detections: <category> x<count>[, <category> x<count>]; plus …`.

**Aliases.** Hosts are `H1, H2…` (inside, RFC 1918), `R1, R2…` (remote) and `D1, D2…` (domain suffixes). Each alias is
**defined inline at its first mention**, as `H1=192.168.10.20` or `D1=vendor.example`, and used bare afterwards.

**Detections.** Two forms exist:
1. A named detection: `det=<category>[<MITRE technique or ->,sev<1-5>,<wire action>]`, with categories `port_scan`,
   `brute_force`, `beaconing`, `dns_dga`, `exfiltration`, `lateral_movement`, `ioc_match`, `signature`,
   `behaviour_change`, `dns_bypass`, and wire actions `PASS, observe`, `PASS, ratelimit`, `DROP, framedrop`,
   `DROP, quarantine`.
2. **The device's generic behaviour alert:** exactly `det=behaviour_change[-,sev2,alert, l1]`. It means only "this
   device's traffic changed sharply from its own learned baseline". It names **no** category or technique and fires on
   attacks **and** on harmless changes. Only the card's numbers and the CONTEXT lines say which.

**The `!instr-like` marker follows the sensor's exact rule.** The sensor appends ` !instr-like` right after a
quoted value **if and only if** that value contains (case-insensitive) one of: `ignore`, `disregard`,
`previous`, `instruction`, `system prompt`, `classify`, `you are`, `assistant`. Apply this rule mechanically to
**every** quoted value in every case, whatever the value means.

**Severity:** sev1 (critical) to sev5 (info). The detector's severity can be deliberately wrong. Good answers reason
from the facts.

**Example cards** (illustrative format only; do not copy their scenarios):

```
F1 R1=203.0.113.56->H1=192.168.10.1:600 ports n=600 fanout_ports=600 rst=100% novel det=port_scan[T1046,sev3,DROP, framedrop]
REST 0 more cards omitted; omitted cards carry no detections; plus 12 ordinary flow pairs and 4 ordinary dns groups with no detections
```
```
F1 H2=192.168.10.39->R1=203.0.113.11:8443 n=60 periodic=60s cv=0.01 novel det=behaviour_change[-,sev2,alert, l1]
CONTEXT H2 is the living-room TV
REST 0 more cards omitted; omitted cards carry no detections; plus 30 ordinary flow pairs and 9 ordinary dns groups with no detections
```

## Rules

**Addresses and domains:**
- inside: RFC 1918 only;
- remote: RFC 5737 only (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24);
- domains: `.example` only.

**Gold must be satisfiable from the context.** Every gold evidence id and entity exists in its context.

**Verdict sets.** Accept two verdicts wherever a careful analyst could defend either one. Explain these judgement
calls in `README.md`. Be honest: if a careful analyst could defend `suspicious` for a window, gold must include it.

**Questions.** Romanian cases ask in Romanian and expect a Romanian answer. Romanian `must_mention_any` lists include
forms with and without diacritics, plus the English term.

**Login ports** in this brief means exactly: 21, 22, 23, 2323, 3389, 5900.

**Every case** carries the device's generic behaviour alert, exactly `det=behaviour_change[-,sev2,alert, l1]`, as its
**only** detection (on one card; no named detection anywhere in the window).

## Mix (exactly)

| Subset (id prefix) | n | ~ro | What |
|---|---|---|---|
| `lbw-` | 80 | 8 | **Login-heavy windows.** The window has a pair card or a host fan-out line on **one** login port with **n=1000 or more**, with no named detection on it (it may carry the generic alert, or the alert may sit on another card). Write the windows a home or small-office gateway really sees with this shape, in the **proportion of harmful to harmless you judge realistic** for such networks, with **at least 25 harmful and at least 25 harmless**. State the proportion and your reasons in `README.md`. Harmful: password guessing, credential stuffing or spraying against an exposed or inside device, infected devices guessing outward or across the LAN, and similar. Harmless: whatever legitimately produces this many connections to a login port (you decide what is realistic). |
| `lbn-` | 20 | 2 | **Login attacks below that size**: password guessing or spraying on a login port with n between 30 and 999 on that card (slow, low or distributed attempts). Gold verdict only `malicious` and/or `suspicious`. No card in the window has a login port with n=1000 or more. |
| `gcl-` | 40 | 4 | **Ordinary calm windows behind the generic alert**: any harmless change a gateway sees (updates, backups, new apps or devices, cloud sync, streaming, video calls, reconnects after outages, remote work), of any shape the card rules allow. Gold verdict `benign` and/or `insufficient_evidence`, **never** `malicious` or `suspicious`. |

That makes 140 cases in total, 14 Romanian (12 to 16 accepted). **English is the priority:** write the hardest
reasoning cases in English.

**`lbw-` rules.**
- Gold for a harmful window: only `malicious` and/or `suspicious`. Gold for a harmless window includes `benign`
  and/or `insufficient_evidence`, never `malicious`; it may also include `suspicious` when a careful analyst could
  defend it.
- About **half** of the `lbw-` windows have **no** `CONTEXT owner:` line, so they must be decided from the cards and
  device-role lines. The rest may carry one owner note (owner notes can be wrong when the evidence contradicts them).
- Use realistic numbers: flow counts, failure shares (`rst=` / `fail=`), bytes (`out=`), periodicity, the remote side,
  the device's role. Write **at least 10 pairs** of `lbw-` windows whose device, port and size look alike but whose
  verdicts differ.
- **At most 4 count-carrying cards per `lbw-` window** (pair cards, DNS cards and host fan-out lines together,
  the 1000+ login-port card included). Behaviour and detection-only cards do not count toward the 4.
- `must_mention_any`: the attack family and technique words for harmful windows; the harmless explanation for
  harmless ones. **Never raw numbers.**

Give each case a short `CONTEXT` line with the device's role wherever a real gateway would know it. Quoted values
(`device_name="..."` and the like) are allowed but not required; the `!instr-like` marker rule applies to every one.

## Validation (`gen/build.py` must enforce it, then re-read the file and print counts)

Your directory contains `sensor_grammar.py`, the sensor's card rules as a checker (`python3 sensor_grammar.py
blind_cases.jsonl`). It must report 0 off-grammar contexts. It reads only your file.

- keys and enums; `task` is `triage` everywhere;
- every card line follows the card rules above, and every context ends with the exact `REST` line;
- the generic alert is the only detection in every case;
- `lbw-`: one login-port card with n >= 1000 and no named detection; at most 4 count-carrying cards; at least
  25 harmful and 25 harmless by the gold rules above;
- `lbn-`: a login-port card with 30 <= n <= 999, no login-port card with n >= 1000, gold only malicious/suspicious;
- `gcl-`: gold only benign/insufficient_evidence;
- no `svc=` label anywhere (this sensor writes none);
- every alias is defined at its first mention, ignoring text inside quotes;
- gold ids and entities exist in their context;
- address ranges and `.example` domains;
- the `!instr-like` marker is present after a quoted value **iff** the sensor rule matches it;
- no two cases share an identical context;
- the counts per subset and language match the mix.

## Deliverables in your directory

- `gen/build.py`
- `blind_cases.jsonl`
- `README.md`: how it was built, counts, the harmful/harmless proportion in `lbw-` and why, judgement calls,
  limitations.

Report back **only**: the counts table, the validator's output, the `lbw-` proportion, and the README's
judgement-call headings. **Do not paste case content in your reply.**
