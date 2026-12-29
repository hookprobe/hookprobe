# 119: What attacks homes and small businesses in 2026, and what heqk sees of it (2026-12-27)

- **Request (operator):** find out how home and business users are attacked now, and close the gaps: "if we cannot stop
  it at least we should be able to see it".
- **Method:** public reports, read on 2026-12-27; then the kernel's source and our own attack lab (doc 118).
- **Limits:** the reports are mostly by security vendors. Figures are theirs, not measured by us. No sample, no malicious
  site and no attack address was touched. "Seen" below means that the code has a rule for it and, where stated, that the
  rule fired in our lab. Nothing here changes the kernel: §5 lists requests, and each needs the operator's yes.

## 1. Answer

1. Most attacks on people now start with the person: a fake advertisement, a TikTok video, an e-mail with a QR code or a
   false "fix this" page makes them run the attacker's command or give away the sign-in. A router cannot see that moment.
   It can see what follows: the download, the call-home, the upload.
2. Two gaps are clear and small. heqk does not watch the ports botnets use **inside** a home (Android debugging 5555,
   telnet 23), and it lets through DNS answers that point an outside name at an inside address.
3. The largest gap is the air. The kernel has no rule for a copied Wi-Fi network, for forced disconnections or for
   jamming.

## 2. The threats

| Threat | What the reports say | What leaves a trace on the network |
|---|---|---|
| Russian military intelligence (APT28) on home routers | Weak TP-Link and MikroTik routers get new DNS settings. Only names related to e-mail and sign-in are answered falsely [1] | DNS goes to an unknown resolver; false addresses for sign-in names |
| Russian groups against Signal and WhatsApp | No malware: QR codes and messages trick people into linking the attacker's device [2] | nothing: ordinary traffic of the app |
| Botnets in cheap Android TV boxes (Kimwolf) | Over 2 million devices. The attacker enters through a proxy program already on a device in the home, then reaches others by Android debugging on port 5555. DNS names pointing to inside addresses defeat the proxy's filter [3] | inside contacts on 5555; outside names with inside addresses; many outgoing connections |
| Mirai family, routers and cameras | Still the most common. Evooo1Bot (since July 2026) adds SSH guessing, a relay and control over port 443 [4] | telnet and SSH guessing; scans; downloads over plain HTTP |
| SSH on Linux | SSHole, CVE-2026-123158: too long a password opens accounts without one, on systems with musl and no PAM (Alpine, OpenWrt, Buildroot). Fixed in OpenSSH 10.6p2. Password guessing remains the main way in [5] | repeated connections to port 22; one short connection for SSHole, not separable from a normal one |
| Data thieves on Windows and macOS (ClickFix) | False repair pages, sponsored search results and TikTok videos make people paste a command. The macOS ones zip passwords and files and send them by HTTP POST; some find a new server through a Telegram page [6] | one upload, often small; regular call-homes |
| Android spyware (ClayRat) | False WhatsApp and TikTok apps from Telegram channels; reads messages, sends itself to all contacts by SMS [7] | call-homes; the SMS part never crosses the router |
| Adware and browser add-ons | Add-ons that were harmless for years were turned into spyware by an update; 4.3 million installs in one campaign [8] | small regular reports to unknown names, inside encrypted web traffic |
| E-mail | Microsoft counted 7.3 billion phishing e-mails from July to September 2026, 12.1 million with QR codes, and a campaign that abuses device sign-in codes [9] | a visit to a new or look-alike name |
| Ransomware in businesses | Data is stolen before it is locked, often with rclone or WinSCP to cloud storage [10] | very large uploads |
| Wi-Fi inside | AirSnitch: someone who is already on the Wi-Fi gets around client isolation; every router tested had at least one weakness [11] | forged frames; address moving between ports |
| Wi-Fi from outside | Networks with WPA2 and no protected management frames can be disconnected and their sign-in recorded and guessed offline (aircrack). WPA3 alone resists; the mixed mode can be pushed back to WPA2 [12] | only in the air |
| Jamming | Used by burglars against wireless cameras [13] | many devices vanish at once |
| Bluetooth headphones (WhisperPair) | Strangers within about 14 m can take over many models. Needs an update of the headphones [14] | nothing on the network |

## 3. What heqk does about each today

Read from the source on `origin/main`.

| Threat | Today | State |
|---|---|---|
| False DNS from another router or resolver | every plain DNS query is decided by Shield; known encrypted resolvers are refused | covered, except unknown encrypted resolvers |
| Account linking by QR code | none | **cannot be seen** |
| Spreading inside, SSH / Windows / remote desktop | rule 117, more than 5 devices in 5 minutes | seen when fast |
| Spreading inside, **Android debugging and telnet** | not in the list (`behavioral.rs`, `LATERAL_PORTS`) | **gap** |
| Outside name, inside address | answers are checked for blocked names, not for their address (`shield.rs`, `reply_blocked`) | **gap** |
| SSH and telnet guessing | rule 124: 20 a minute, or 30 in half an hour | seen when fast; many real persistent guessers are slower (docs 120, 121) |
| SSHole | none | cannot be told from a sign-in; the remedy is the update |
| Program download over plain HTTP | rule requested (doc 110) | waiting |
| Mirai-like control | rule approved (doc 113) | being built by HomePods |
| A device that relays strangers' traffic | none: rules 133 and 150 count only places that do not answer | **gap** (§5, 10) |
| Regular call-home | rule 116, spacing within 15% | irregular ones are missed by design |
| Upload | rule 118: 50 MB a minute, or 100 MB in 15 minutes; IPv4 only | small thefts and IPv6 are missed |
| Known bad names, addresses and programs | signed lists, rules 125 and 302 | as good as the lists |
| Copied network, forced disconnection, jamming | no rule in the kernel; doc 109 plans the first | **gap** |
| Client isolation | on; IPv6 router and DHCP forgeries have rules 121, 127, 137 to 148 | AirSnitch itself never tested |

## 4. What our attacks showed

Attacks run from Kali Linux (nmap, hydra, nikto, sqlmap, all current) and small scripts of our own, between containers on
two internal networks without a way out (`tools/neuro-research/lab/attacks118`). The recordings were then replayed through the
real detection code of the kernel in QEMU (`tools/detbench`). Each attack ran once, so this shows which rules can fire,
not how often. The web rules (doc 117, v6) read the same recordings on the Mac; heqk itself runs their earlier version 5,
in a bench build only.

| Attack | Noticed by | Verdict |
|---|---|---|
| Port scan, 1,000 ports fast; 200 ports by full connection | 113 (and 301) | seen |
| Port scan, one port every 12 s, cut off after 40 ports, 39 of them closed | only 2 (it touched telnet) | one port short of rule 113's slow tier (§4.1) |
| One port on many outside addresses, fast and slow | 133, 150 | seen |
| SSH guessing, 200 passwords fast | 124 | seen |
| SSH guessing, about 21 tries in 9 minutes | none | missed, below rule 124's 30 in half an hour |
| One password on ten machines | 117 | seen |
| Spreading by SSH, one machine a second, and one every 55 s | 117 | seen |
| Spreading by **Android debugging**, ten machines | none | **missed** |
| Spreading by **telnet**, ten machines | only 2, "telnet access" | not seen as spreading |
| Android debugging sweep over 98 addresses | only 112, for the address requests | not seen as a sweep |
| Theft, 120 MB at 4 MB/s | 118 | seen |
| Theft, 1 MB every 10 s, 50 MB in all | 116, only because of the fixed rhythm | not seen as a theft |
| Theft, 8 MB once; 8 MB six times (part of that recording was lost) | none | **missed** |
| Call-home every 20 s; every 10 to 30 s at random | 116 | seen |
| Data hidden in DNS names | 119, 146, 147 | seen |
| 300 random DNS names, all answered "no such name" | none | missed |
| False router address (ARP) | 127, once the true router had been heard | seen |
| Linux program over plain HTTP | none, rule requested (doc 110) | missed until built |
| nikto, sqlmap, back door name, WordPress entry points | web rules v6, 4 of 4 | seen by v6 only on the Mac |

The one "normal user" raised one alert (116): it was a script that asked for pages every 12 seconds, which is what a
call-home looks like. It is not evidence about real users.

**Corrections made on the way.** The first recording of the large theft had lost most of its frames and was discarded; the
repeat lost none. The false address attack was first counted as missed, because splitting the recording by attacker had
removed the true router's own answer; with that frame back, rule 127 fires.

**Harmless counts for the two gaps.** On the 27 UNSW development devices (1,047 device-days):

- 741,136 DNS answers with an IPv4 address: **0** pointed to a private, loopback or zero address.
- Contacts to telnet (23, 2323), Android debugging (5555) and the ports of rule 117: never more than 1 inside peer in 5
  minutes. The rule needs more than 5.

These are smart-home devices. Computers, phones and media servers were not in this count; some media servers do use outside
names with inside addresses.

### 4.1 Correction: the slow port scan (2026-12-27)

An earlier version of the table said "45 ports, missed as a scan". That was wrong. Our time limit had stopped nmap after 40 ports; port 22 was open and 39 were closed. Rule 113 has a slow tier that reports
40 **closed** ports in 30 minutes, so the scan ended one port short of it.

Made-up scans replayed through the kernel (`tools/neuro-research/lab/slow_ports.py`), the same on the direct and on the router's path:

| Scan of one inside device | Rule 113 |
|---|---|
| 45 or 40 closed ports, one every 12 s | alert |
| 39 closed ports, one every 12 s | quiet |
| 60 closed ports, one every 29 s | alert |
| 60 closed ports, one every 60 s | quiet: only 30 fall into 30 minutes |
| **200 ports, one every 12 s, the target answers nothing** | **quiet** |
| **200 ports, 50 a second, the target answers nothing** | **quiet** |

The last two are the real gap. Rule 113 counts only ports that were answered (ADR 0049 D3), so that forged or stray packets cannot make someone look like a scanner. A computer whose firewall drops packets
silently hides the scan of itself. Rules 133 and 150 do not help: they count addresses, not ports.

Doc 127 counted (2026-12-28) how often a report on 40 unanswered ports would be a false alarm: never in 1,526 device-days, but few of those devices ever met silence. No rule is proposed yet.

## 5. How to close the gaps

Order by use for the owner and by effort. All are "see and tell", none blocks unless stated.

| # | Change | Why | Harmless evidence | Who |
|---|---|---|---|---|
| 1 | Rule 117 also watches 23, 2323 and 5555 | how botnets spread in homes; missed in our lab | 0 in 1,047 device-days | approved, in hookprobe/hookprobe#3100 (§5.2) |
| 2 | Report an outside name that is answered with an inside, loopback or zero address (report only) | the Kimwolf trick, also used against routers and cameras | 0 of 741,136 answers on smart-home devices; Windows computers, media servers and filtering DNS services do raise it (§5.3) | approved, in #3100 as rule 151 (§5.2) |
| 3 | Program download rule | the step after most break-ins | doc 110, PASS | waiting in HomePods' session |
| 4 | IPv6 in rule 118 | uploads over IPv6 are invisible | doc 115 | approved, in #3100 (§5.2) |
| 5 | Report when many Wi-Fi devices vanish at once | the only trace of jamming or forced disconnection without a second radio | doc 120: 1 case with others still working in 68.7 days, probably a missing day in the recording; a leave counter comes first | Neuro counts, HomePods builds |
| 6 | Report a network that copies our name | doc 109 | P1 not started | HomePods, with the operator's yes |
| 7 | Small thefts: a device that sends unusually much to a place it never used | a fixed limit cannot separate this from a photo backup | measured in [doc 122](122_UPLOADS_TO_NEW_PLACES.md): 1 MB or more to a new name is rare on smart-home devices (2 alerts in 1,053 device-days), but not on smart TVs (12 in 23 days, [doc 125](125_SMART_TVS_AND_THE_THREE_NEW_RULES.md)); no rule yet, computers and phones open | Neuro, then HomePods |
| 8 | Check that a station claiming the router's **own** address raises rule 127 on the real device | the rule compares with an earlier claim, and we did not find where the router's own address is entered | it did not: 0 alerts in the replay on main | approved, in #3100 (§5.2) |
| 9 | Report a smart-home device that asks for 20 different names that do not exist | malware that invents names; missed in our lab | [doc 123](123_MANY_NAMES_THAT_DO_NOT_EXIST.md): 0 alerts in 584 device-days, and on three smart TVs 0 in 33, just enough days ([doc 125](125_SMART_TVS_AND_THE_THREE_NEW_RULES.md)); blind where lookups are encrypted; computers and phones open | approved for the bench, HomePods is building it |
| 10 | Report a smart-home device that talks to 48 different places in a day | a TV box or app that rents out the line (Kimwolf); rules 133 and 150 skip places that answer | [doc 124](124_DEVICE_THAT_TALKS_TO_MANY_PLACES.md): 0 alerts in 770 device-days; **not for smart TVs**: a normal TV talks to as many places as a relay ([doc 125](125_SMART_TVS_AND_THE_THREE_NEW_RULES.md)) and uploads as much as many of them ([doc 126](126_UPLOAD_OF_A_RELAY_PLAN.md)); no real relay measured | approved for the bench, HomePods is building it |
| 11 | Report a device that tries many different ports of one inside device that answers none of them | a scan of a firewalled computer raises nothing, however fast (§4.1) | [doc 127](127_PORTS_WITHOUT_ANSWER_PLAN.md): 0 alerts in 1,526 device-days, but few devices ever met silence | not proposed yet |
| 12 | Report a new place that a smart-home device keeps contacting through the day, at any rhythm | rule 116 needs regular spacing; malware varies its call-home times on purpose | [doc 128](128_IRREGULAR_CALL_HOME.md): fails; a camera alone gave 6 false alerts in 5 days | none, the gap stays open |

For the owner today: use WPA3, not the mixed mode, where all devices allow it (`security=wpa3` exists). Update every OpenSSH on
Alpine, OpenWrt or Buildroot to a fixed package.

### 5.1 A fixed test for the four points under way (2026-12-27)

HomePods reports that the operator approved four event-only points in their session: rule 127 for the device's own addresses, rule 117 with ports 23, 2323 and 5555, rule 118 for IPv6, and a new rule 151
for public names answered with inside addresses (rows 1, 2, 4 and 8). They are written there and not on main yet.

`tools/neuro-research/lab/gap_cases.py` holds 19 made-up cases, 11 attacks and 8 harmless look-alikes, with the expected answer of each fixed before the new code was seen. Replayed through the kernel's own code in
QEMU **without** the four points: **0 of 11 attacks seen, 8 of 8 look-alikes quiet.** With ports that rule 117 watched before (22, 445, 3389) in place of the new ones, it fires at 6 inside devices and not at
5, so the cases for it are sound. The other three rules' cases are proven only by a kernel that has them.

"Quiet" speaks for the rule under test: 20 tries of one port at an even pace raise rule 116, as before.

### 5.2 The four points in the replay (2026-12-28)

HomePods put them into hookprobe/hookprobe#3100 (branch `fix/rule127-own-address`, not on main at the time of this test). Replayed through that kernel in QEMU; the
first version and the one of the pull request (5a4248097) gave the same alerts:

| | Main, ad1863ed7 | The branch as it is | The branch, replay corrected |
|---|---|---|---|
| Attacks seen, of 11 | 0 | 9 | **11** |
| Harmless look-alikes quiet, of 8 | 8 | 8 | **8** |

- **The two misses of the second column are the replay's, not the rule's.** Both are for rule 127, which must know the router's own address. The router registers it at
  start-up, the replay never did. The correction is two lines in the replay, made in a throwaway copy and proposed to HomePods.
- The third column was measured on the first version; the pull request differs from it only by later changes on main.
- **Recorded lab attacks** (§4): rule 117 now sees three spreads that were missed (one sweep and two spreads over ports 5555 and 23). With the corrected replay, rule 127 sees the lab's
  real ARP attack, which was missed before. No alert disappeared, and ordinary traffic raised none.
- For that, the lab's own router was given the replay's hardware address in the recordings. Before, rule 127 rightly took it for an impostor.
- **HomePods took all three points** (15a4eae81 of the pull request): the two lines of the replay, and an exception for claims that carry the router's own hardware address, in case a frame of its
  own ever comes back in. That version, unchanged by us: 19 of 19, ordinary traffic quiet, no alert lost. Not tested on a board.

`tools/neuro-research/lab/check_branch.py REF FOLDER` repeats all of this for any kernel branch in about two minutes and lists every alert that changed.

**Replayed again on main, 2026-12-29** (7d8e3760c, after a day of kernel repairs and patches; `check_branch.py origin/main`, in QEMU, not on a board): the 19 made-up cases 19 of 19; the five recordings of lab attacks and the slow port scans alert for alert the same as on 2026-12-28 (38f2f58cf): no alert lost, none new, ordinary traffic quiet. The nine ordinary-lookup cases of section 5.3: 5 as wanted, 4 harmless ones reported on purpose, **0 wrong**; on 2026-12-28 one was wrong, Windows' connection test, which HomePods has silenced since.

### 5.3 Rule 151 and ordinary lookups that get an inside address (2026-12-28)

Our count of 741,136 answers was on smart-home devices. Computers and media servers do get inside addresses for public names. We asked public DNS servers for well-known names on
2026-12-28 and replayed the answers through the kernel of 15a4eae81:

| Lookup | Real answer | Rule 151 |
|---|---|---|
| Windows tests its connection: `dns.msftncsi.com`, IPv6 | `fd3e:4f5a:5b81::1`, the same from two DNS services | **reports it** |
| A Plex app finds the media server at home: `192-168-1-10.<id>.plex.direct` | the address written in the name | **reports it** |
| A mail server asks a block list: `2.0.0.127.zen.spamhaus.org` | `127.0.0.2` and similar, meaning "listed" | **reports it** |
| A filtering DNS service blocks a name (AdGuard; Cloudflare 1.1.1.2) | `0.0.0.0`, over IPv6 `::` | **reports both** |

- **Known elsewhere:** other routers' logs show the same false warnings for [the Windows test](https://discourse.pi-hole.net/t/finding-the-source-of-a-dns-rebind-attack-via-dns-msftncsi-com/53449) and for
  [Plex](https://forums.plex.tv/t/adding-plex-direct-to-dns-rebinding-protection-whitelist/754355).
- **Why it matters although the event is low and blocks nothing:** the rule reports once per device in its waiting time. A harmless lookup starts that time, and a real attack within it raises no event.
- **How often it happens in a home was not measured.** We do not know how many Windows computers ask for the IPv6 answer, or how often.

**Proposed to HomePods**, each narrow:

1. **Windows test:** quiet for exactly this name with exactly this address. No attacker chooses that answer.
2. **Plex:** quiet when the answer is the address written in the first part of a name under `plex.direct`. This leaves a hole: the name works for any inside address, so an attacker could use it. The
   alternative is to keep the report and say "often a media server".
3. **Block lists of mail servers:** quiet when the name starts with four numbers and the answer lies in 127.0.0.0/8, except 127.0.0.1. *This proposal was wrong, see below.*
4. **`0.0.0.0` and `::`:** when several unrelated names in the home get only this answer, the DNS service is a filter; from then on count them and do not report. Until then report. The number of names is
   not measured; 3 is our guess. It hides an attack with `0.0.0.0` in homes with such a service.

`tools/neuro-research/lab/inside_answers.py` holds nine cases: the five above, and four that must still be reported, among them the same names with another address. 15a4eae81: 4 of 9 as wanted.

**HomePods' answer (2026-12-28):**

- **Windows test: taken**, in a small change after the pull request.
- **Plex: still reported**, because of the hole named above.
- **Block lists: not taken, and rightly.** An attacker can choose both the name and the answer: `1.2.3.4.evil.com` with `127.0.0.2` would have been quiet. On Linux that address reaches every service on the
  device that listens on all addresses, for example Android debugging on port 5555. We had missed that.
- **`0.0.0.0` and `::`: still reported** until the number of names is measured; a rule that learns this is the operator's decision.

So four harmless lookups stay reported on purpose. The tool lists them as "known" and does not call them right. The price stays too: such a report starts the waiting time in which a real attack by the same
device raises no event.

## 6. What we should say openly

heqk cannot see an account that is linked by a QR code, a password typed into a false page on a new name, an add-on that
reads the browser, SMS, or Bluetooth. For these the honest help is advice: updates, security keys or passkeys, no pasted
commands, no unknown TV boxes, WPA3.

## Sources

1. [Help Net Security, 7 April 2026](https://www.helpnetsecurity.com/2026/04/07/russian-hackers-router-hijacking-dns-credential-theft/); [FBI notice I-260407-PSA](https://media.defense.gov/2026/Apr/07/2003907743/-1/-1/0/I-260407-PSA.PDF) (search summary only)
2. [The Hacker News, March 2026](https://thehackernews.com/2026/03/fbi-warns-russian-hackers-target-signal.html) (search summary only)
3. [KrebsOnSecurity, 2 January 2026](https://krebsonsecurity.com/2026/01/the-kimwolf-botnet-is-stalking-your-local-network/)
4. [Fortinet on Evooo1Bot](https://www.fortinet.com/blog/threat-research/multi-functional-linux-botnet-evooo1bot)
5. [SecurityWeek on SSHole](https://www.securityweek.com/hackers-exploiting-sshole-authentication-bypass-in-openssh/)
6. [Microsoft, 6 May 2026](https://www.microsoft.com/en-us/security/blog/2026/05/06/clickfix-campaign-uses-fake-macos-utilities-lures-deliver-infostealers/); TikTok: [BleepingComputer](https://www.bleepingcomputer.com/news/security/tiktok-videos-now-push-infostealer-malware-in-clickfix-attacks/) (2025, search summary only)
7. [Zimperium on ClayRat](https://zimperium.com/blog/clayrat-a-new-android-spyware-targeting-russia) (2025, search summary only; it targets users in Russia, and no report we found ties it to the Russian state)
8. [Malwarebytes, December 2025](https://www.malwarebytes.com/blog/news/2025/12/sleeper-browser-extensions-woke-up-as-spyware-on-4-million-devices) (search summary only)
9. [Microsoft, 5 November 2026](https://www.microsoft.com/en-us/security/blog/2026/11/05/email-threat-landscape-q3-2026-trends-and-insights/)
10. [Triskele Labs 2026](https://www.triskelelabs.com/resources/state-of-cyber-2026-dfir) (search summary only)
11. [AirSnitch paper, NDSS 2026](https://papers.mathyvanhoef.com/ndss2026-airsnitch.pdf) (search summary only)
12. [arXiv 2602.23513](https://arxiv.org/pdf/2602.23513) and [SecureW2](https://securew2.com/signal/wpa3-hack-evil-twin-downgrade-why-transition-mode-keeps-wifi-vulnerable) (search summary only)
13. [Security Journal Americas](https://securityjournalamericas.com/wired-cameras-wireless-wifi-jammers/) (search summary only)
14. [Malwarebytes, January 2026](https://www.malwarebytes.com/blog/news/2026/01/whisperpair-exposes-bluetooth-earbuds-and-headphones-to-tracking-and-eavesdropping) (search summary only)
