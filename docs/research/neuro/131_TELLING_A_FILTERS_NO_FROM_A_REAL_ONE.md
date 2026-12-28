<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 131: Telling a filter's "no such name" from a real one (2026-12-28)

- **Status:** checked by reading public source code and by asking public DNS services. Of the filter programs only unbound was run; AdGuard Home,
  Pi-hole and blocky were read, not run. That test is still missing.
- **Why:** an advert filter that answers "no such name" (NXDOMAIN) would set off the missing-names rule on normal smart TVs and computers ([doc 130](130_AN_OWN_FILTER_THAT_SAYS_NO_SUCH_NAME.md)). Its idea was: a real answer carries
  an SOA record, a filter's does not.
- **The idea as it stood fails, a sharper one holds so far.**

- **Later the same day:** AdGuard Home, blocky and Pi-hole were run after all, and the sign holds for all three ([doc 132](132_SHIELD_AGAINST_OTHER_FILTERS.md)). The text below is from before.

## 1. The sign

A real NXDOMAIN carries in its authority section the SOA record of the zone that knows the name does not exist (RFC 2308). That zone lies **above** the name: for `zz1.example.de` it is `example.de` or `de`. It cannot be the name itself, because a
zone's own name exists.

**Sign of a filter: the answer has no SOA record, or the SOA record's owner is the asked name itself.**

## 2. What filter programs answer

Read in the source on 2026-12-28, only the setting "answer with NXDOMAIN":

| Program | Commit | SOA record | Caught by the sign |
|---|---|---|---|
| AdGuard Home | e3358270cf | yes, owner = asked name (`genSOA`) | yes, not by the old idea |
| blocky | 785f13f1a5 | yes, owner = asked name (`CreateSOAForNegativeResponse`) | yes, not by the old idea |
| Pi-hole FTL | c7990ff1a8 | none (`setup_reply` empties the section) | yes |
| unbound, `always_nxdomain` | 720d1e0df9 | none, unless the owner of the list writes one into the zone | yes in the usual case; **run, §3** |
| Quad9, its test name, two addresses | measured | none, and "recursion available" is off | yes |

Not looked at: response policy zones (RPZ), whose SOA record is that of the list, so its owner is neither the name nor above it; other programs and services.

## 3. What real answers look like

15 made-up names under 12 endings, as A and AAAA, at nine public services (Cloudflare with and without filter, Google, Quad9, OpenDNS, AdGuard, Control D, CleanBrowsing, DNS4EU): **270 of 270 answers were NXDOMAIN with an SOA record whose
owner lies above the name.** A first round with 8 names gave 128 of 128 with an SOA record; its first try had lost answers to a time limit and was repeated.

This was one evening, one line and well-known services. A provider's own DNS server was not asked.

**unbound 1.26.2, run for a few seconds on the Mac, reachable from that Mac only:** two blocked names and one name of a `static` zone came back without an SOA record. Two real missing names had one, with owner `com` and `bbc.co.uk`, the
first time and again from unbound's cache.

## 4. Can an attacker use it to hide?

- The rule is for malware that tries many made-up registered names. "No" to those comes from the registry of `.com` or `.de`, and the attacker does not write that answer.
- Names below the attacker's own domain are one registered domain and count once in any case.
- An attacker who controls the DNS service itself could forge the answer. That attacker could also answer with anything else.
- So leaving these answers out opens no way that we can see.

## 5. What can go wrong

- **A caching router in between.** If it answers a repeated missing name from memory without the record, that answer is left out. unbound keeps the record (§3), and dnsmasq does too in the version inside Pi-hole FTL, if upstream sent it.
  Older versions, which many home routers carry, were not looked at. The first answer for a new name comes from upstream, and the rule counts different names, so this should cost little.
- **A DNS service that never sends the record** would make the rule blind without a word. So answers left out must be **counted and shown**, never dropped silently.
- A name reached through an alias (CNAME) can carry an SOA record of another zone. It is neither missing nor equal, so it is counted as before.

## 6. Proposal for the kernel

For the missing-names rule only: do not count an NXDOMAIN whose authority section has no SOA record, or whose SOA owner equals the asked name; count these in a number of their own. The reply is never changed. If the record cannot be read (cut-off or
malformed), count the answer as real.

**Before it is built:** run AdGuard Home, Pi-hole and blocky once on the Mac and look at the real answers, because source code read is not behaviour measured. Installing them needs the operator's yes. Until then the message can name the other
explanation, as doc 130 proposes.
