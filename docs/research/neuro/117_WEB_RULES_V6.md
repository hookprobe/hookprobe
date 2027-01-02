# 117: Web rules v6, from the logs of our own public web server (2026-12-27)

**Status: written and tested on development data. The held-out test of §5 has not run; it needs logs that do not exist yet.** The web lens on the device runs v5.
v6 is not in the kernel, and nothing here asks for that before §5 has passed.

## 1. Question

v5 passed on a public data set (doc 97). Does it catch what really arrives at a public web server?

## 2. The look

The operator shared two logs of HookProbe's public web server. The look was not pre-registered, so **both logs are development data and can never be a held-out test.** The
rules ran in memory on the machine that holds the logs; only totals and two names of back doors left it. Nothing was used to train a model.

| Log | Content | Limits |
|---|---|---|
| Web access, 19 hours (26 to 27 December) | 2,658 requests, 298 sources, with status codes | short |
| Firewall, April to December, without internal jobs and tests | 2,420 requests, 630 sources | no status codes, so H2 and H5 cannot fire; almost only POST; bodies up to 512 bytes, some removed |

**Labels.** A source counts as attacking if one of its requests matches a fixed list of attack patterns that I wrote for this look. That is rough: it is not a person's judgement, and
R-W6 below shares ideas with it. The firewall's own verdicts are not labels.

**Visitors' data.** The logs hold addresses and requests of visitors, which is personal data. They are for development only and never for training. They stay on the machine where the
operator put them; no copy was made. Apart from the two names below, only totals left it. This text, the rules and the tests contain no address, no user agent and no full request line from them. One exception, stated openly: names of
attack targets that also occur in the logs are used in the rules, the tests and the lab scripts (the two `alfa` back-door names and WordPress API paths). They are attack tools' own
strings and say nothing about a visitor. All other requests in the tests are made up. 

**What the logs can hold.** Request bodies of up to 512 bytes can contain names, mail addresses or passwords. The server is the site for managed customers, so requests of customers or their
devices are probably among them. Internal jobs and tests were left out of the firewall log; customers were not, and I did not count them. The operator confirmed on 2026-12-27 that the customers' terms allow
using their web requests to improve our security rules. I have not read the terms myself. The use stays limited to that: rules, not training.

**Deletion:** undecided, for who and when. The operator decides.

## 3. What v5 missed, and why

| Log | Attacking sources caught by v5 | Other sources alerted |
|---|---|---|
| Web access | 3 of 7 | 0 of 291 |
| Firewall | 19 of 67 | 1 of 563 |

- The seven scanners behave almost alike: 75 to 113 requests, most within half a minute. Their share of 4xx answers was 0.41 to 0.55; v5 needs 0.5.
- Each asked for 15 different sensitive files, but only 2 of them at the root of the site. v5 looks only there, and needs 3.
- 26 sources guessed where a WordPress API might be installed. v5 has no rule for that.

## 4. v6

| Change | Rule | Idea |
|---|---|---|
| R-W6 | H4 | names of files that hold secrets, and left-over files, count at any depth |
| R-W7 | H5 | 20 different pages answered 404 in 10 minutes count, whatever share they are |
| R-W8 | H7, new | one well-known entry point asked for under 3 or more folders in 10 minutes |
| | H1 | names that only a planted back door has |

The thresholds were set before the first run and not changed after it. File: `tools/neuro-research/lab/http_rules_v6.py`.

| Development data | v5 | v6 |
|---|---|---|
| Web access: attacking sources caught | 3 of 7 | **7 of 7** |
| Web access: other sources alerted | 0 of 291 | 0 of 291 |
| Firewall: attacking sources caught | 19 of 67 | **36 of 67** |
| Firewall: other sources alerted | 1 of 563 | 1 of 563 |
| Lab, 12 attack groups: incidents | 17 | 17, the same in each group |
| Lab, 4 benign groups (6,805 requests): incidents | 0 | 0 |
| UNSW homes, development half: 27 devices, 386,251 requests: incidents | 0 | **0** |

**Still missed.** Most of the other 31 sources sent a single request, for example one call to a WordPress API at the root. One such request is also what a real
WordPress visitor sends, so v6 stays silent on purpose. The low and slow AI agent of doc 64 (`x-agentB`) is still not caught.

## 5. Held-out test (fixed now, before the data exists)

- **Data:** the access log of the same server, with status codes, for at least 7 days that start after this document is merged. Nobody opens it before the run.
- **Rules:** `http_rules_v6.py` as merged; v5 runs beside it for comparison. Its hash is recorded before the run.
- **Labels, independent of the rules:** a reader decides from a source's requests whether it was looking for weaknesses. The reader gets every source with 10 or more requests, every
  source that v5 or v6 alerts on, and 20 other sources drawn at random, in random order. They do not see which rule alerted or why a source is on the list, and do not use the patterns
  of `SECRET_FILE` and `ENTRY`. The reader is not the author of v6. The labels are fixed before they are compared with the alerts.
- **PASS** needs all three: at least 10 attacking sources with 10 or more requests each, else no verdict; at least 80% of those caught; at most 1% of the sources not labelled as attacking
  alerted. Unread sources count as not attacking; none of them has an alert. Results of H4 and H7 are also given apart, because their patterns were written after seeing this server's logs.
- **Before the week is recorded:** the operator settles who reads, and who deletes the week's log and when. Undecided today; without it the test does not run.
- One run. A miss is reported and not tuned away on the same data.

## 6. Addendum before the test week (2027-01-02)

Written before the week is recorded. No log was opened for it; the programs were written and tried on made-up lines only.

**The two things section 5 left undecided**

- **Who reads:** the operator. The data session asked in its own session and reports the answer as "I'll read them". The operator is not the author of v6.
- **Who deletes, and when:** as decided on 2026-12-27: this session deletes the server's data by 2027-01-31 at the latest, after a last yes that names the files.

**The programs, fixed now**

| File | SHA-256 | What it does |
|---|---|---|
| `lab/http_rules_v6.py` | `1c7497ce8cc0d8a7…` | the rules under test, unchanged since 2026-12-27 |
| `lab/http_rules_v5.py` | `277227e886ed10f8…` | beside it for comparison, unchanged |
| `lab/weblog_alerts.py` | `c706dfba79d58728c2732ba7e26811953faf6d5b92cab5a6eff417ce1a3a68bc` | puts the access log through both and writes which source each alerts on |
| `tools/intel-data/blindread.py` | `fbee7b1aceae6cd771d1cac5b1bad4075f27675bd6b74a2d7be1f9403905010c` | the data session's: shows the reader the sources blind, fixes the answers, compares |

v6 reads packet captures; the test has an access log. `weblog_alerts.py` changes neither rule file. It hands each source's log lines to the rules' own function as a request and the server's answer, one source at a time. Every rule counts per source, so that changes nothing. Both programs read a log line by the same pattern and were run side by side on made-up logs (plain and compressed): same lines, same failures, same count per address. `weblog_alerts.py` does not print how many sources have an alert, because the person who starts it may be the reader; those counts come out only after the answers are fixed.

**What a log cannot give, so that nobody reads more into the result**

- No request bodies and no headers except User-Agent and Referer. So H6 (password guessing) fires only on passwords written in the address, not in bodies, and the header signatures of H1 only in User-Agent and Referer. A source that only a body or another header would have given away counts as missed.
- The server writes some bytes escaped in its log (a quote as `\"` or `\x22`). The rules see the escaped form, not the byte that was sent.
- If more than 1% of the lines do not parse as a "combined" or "common" log line, the program stops and writes nothing. The format of the new log is not known to this document.
- If the server stands behind a proxy, the log's address may be the proxy's. Then "source" would not mean a client, and the test has no verdict. As a rule: a log with fewer than 100 sources is refused (below 100, 1% is less than one source anyway). That does not prove there is no proxy, so the server's owner is asked before the week.

**Rules of counting, fixed now**

1. Every address in the log is a source. None is left out beforehand, our own jobs included: section 5 names no exception.
2. "Not sure" from the reader counts as not attacking.
3. A source is caught if v6 has any alert for it. "H4 and H7 apart" means: how many sources are caught by these two alone.
4. The alert file holds addresses. It stays on the machine with the log, nobody prints or reads it before the labels are fixed, and it is deleted with the log. Only totals leave that machine.

**Still to be asked of the operator:** the start of the week, by server and dates, and who starts the two programs on the machine with the log. The latest start is about 20 January. Until then nobody opens or copies a log.

## 7. The test week is dropped (2027-01-02)

**Status: the held-out test of section 5 was not run. v6 stays unproven and is not proposed for the kernel.**

The data session reports the operator's answer to "Shall we skip the January web rules test?" as "Yes, skip it". No new log was opened, copied or listed for this section.

**Why.** Before any start, the data session read how the server writes its log. Two things make the test as prepared impossible there:

- The log's line format does not fit the two programs of section 6. Both would stop.
- The log holds no query strings (the part of an address after `?`) and no Referer. A rule cannot see what is written there, and the reader could not see it either.

**What this says about the look of section 2.** The web access log of December was very probably written the same way. I did not open it again; I read my own commands of 27 December, which show its shape but not whether any entry held a `?`. If it held none:

- The web-access figures of section 3 (v5 caught 3 of 7) rest on paths only.
- These parts of v6 were never seen in a real web access log, only in made-up tests: H1 signatures in a query, H6 on passwords in the address, and the `rest_route=` form of H7.
- The finding on guessed WordPress folders (26 sources) came from the firewall log. Whether its entries held query strings I cannot say.

**A mistake of mine.** Section 6 and `weblog_alerts.py` were written for the common log formats, although the record of my own commands showed another. I had not looked there first. The two programs stay on main unchanged; they fit a log in "combined" or "common" format and nothing else.

**What stays**

- The rules of section 5 and the counting rules of section 6 stay fixed for a later test.
- A later test needs a new plan, the operator's yes, a log that holds the full address of each request, and its own deletion date.
- The deletion of the December data is unchanged: all of it by 2027-01-31, after a last yes that names the files.
