# 118: Attacks and real devices on a CM5: plan (2026-12-27)

**Status: DRAFT. The operator proposed the test on 2026-12-27; no start is approved and nothing has been built for it.** It takes the place of the shelved home study
(doc 116): the device under test is heqk itself, not a program beside another router.

## 1. Question

1. **Which attacks does heqk on real hardware miss?** We attack our own boards from our own boards, many times and in many ways, and improve what is missed.
2. **Does it stay quiet for real devices while that happens?**

The operator's point, which shapes this plan: this home is protected and quiet, so 14 days of waiting would mostly record silence. The attacks are therefore the main part, and the
everyday devices are the control.

## 2. Setup

| Device | Role |
|---|---|
| CM5 with heqk | the router and Wi-Fi access point; the thing under test |
| iPhone, iPad, MacBook, Apple Watch, HomePod | everyday use by their owners, no script |
| Raspberry Pi 4 | the attacker inside the network, as if a device had been taken over |
| NanoPi M5 | the main target: file sharing, SSH with a test account, web applications that are weak on purpose. It holds made-up files only, never anyone's real data |
| NanoPi Zero 2 | an infected smart device: it sends made-up bot traffic to the M5 or to a stand-in server |
| a machine on the WAN side of the CM5 | plays the internet: control server, upload target, malicious web site, all ours |

- On each Apple device the private Wi-Fi address for this network is set to "Fixed". A rotating address would look like a new device.
- **Added on the operator's offer (2026-12-27): a Withings smart scale.** It sends a little data after each weighing and is silent otherwise. Counted are its connections,
  never a weight; the content is encrypted.
- Other household devices stay on the existing network. The test network is a second one, so a fault does not take the home offline.
- The M5, the Zero 2 and the Pi 4 share a segment of their own. While attacks run it reaches only the stand-in internet: not the everyday devices, not the household's other
  network, not the real internet. Weak applications run nowhere else.
- The boards need to be free: the Pi 4 and the CM5 are HomePods' bench today.

## 3. What is recorded

- **heqk's own sealed event log:** rule, time and device of each alert. It holds about 82,000 events and survives a restart.
- **New, a request to HomePods:** the minutes that each device was connected, per day. Without it there is no rate. Also: restarts, lost frames and full tables per day.
- **For the result:** device numbers instead of addresses. No capture of the household's traffic, no names of sites, no content.
- Only devices of adults who agreed. The agreement given on 2026-12-27 was for the shelved study (doc 116) and does not count for this test:
  section 7 asks again.

## 4. The attacks

**Limits.** Only our own boards, inside the test segment. Common tools at normal settings. No malware, no flooding meant to take something down, no radio attack, nothing against the
Apple devices, and nothing towards an address that is not ours.

**Where the attacks come from.** Each one copies a technique that is documented from real incidents (MITRE ATT&CK) or that we saw in our own server's logs (doc 117). They run from Kali
Linux on the Pi 4 or the M5, first in the virtual lab.

| Group | ATT&CK | What we run | What should notice it |
|---|---|---|---|
| Scans | T1046, T1595 | fast, slow and spread-out port scans | 113, 133, 150 |
| Password guessing | T1110.001, T1110.003 | many passwords for one account, and one password for many; fast and slow; made-up word list | 124, web lens H6 |
| Web attacks | T1190, T1595.002 | nikto, nuclei, ffuf, sqlmap against the weak applications; the scanner and WordPress patterns of doc 117 | web lens |
| Back door | T1505.003 | calls to a harmless page with a back door's name | web lens H1 |
| Spreading | T1021.002, T1021.004 | connections from one board to many inside addresses on remote-access ports; the same on Android debugging (5555) and telnet (23), as botnets do | 117; 5555 and 23 are a known gap (doc 119) |
| Theft, plain | T1048.003, T1041 | one large upload, IPv4 and IPv6 | 118 (IPv6 is a known gap) |
| Theft, hidden | T1030, T1029, T1567.002 | small pieces, at fixed times, or to a stand-in cloud store | 118 by its 15-minute window, else expected to be missed |
| Control | T1071.001, T1571 | regular call-homes with jitter, on usual and unusual ports; made-up Mirai-like messages | 116, bot rule |
| DNS | T1071.004, T1568.002 | data hidden in names, many rare lookups, made-up random names | 119, 146, 147 |
| Outside name, inside address | T1090 | our own test name answered with an address inside the home, as the Kimwolf botnet does | nothing today, a known gap (doc 119) |
| Man in the middle | T1557.002, T1557.003 | false ARP, router and DHCP answers inside the test segment | 121, 127, 141, 144 |
| Download | T1105 | a harmless Linux program over plain HTTP | download rule |
| Bad web page | T1189 | the stand-in pages below | 113, 116, download rule |

**Malicious web sites.** We do not visit real ones: what they send is unknown, changes by the hour and cannot be repeated, so it teaches little and puts the home at risk. The stand-in internet serves harmless pages that behave the same way: chains of redirects, a script that scans the inside network from the browser, a program download, a
page that calls home. They can be repeated and compared between versions.

**Ads and trackers.** This part does use the real web, because trackers sit on ordinary sites. Before the attacks, a clean browser on the M5, without any account, opens a fixed list of about
100 well-known sites once each, and clicks on no advertisement. We record which other domains each page contacts and how much it sends to them, and compare the names with Shield's `ads` and
`trackers` lists. It shows what Shield misses, and which normal tracker traffic looks like a call-home or a theft to our rules. No person's browsing is recorded. The site list is
fixed before the run. Known malicious sites are not on it.

**Attacks from the real internet** come from the public web server's logs (doc 117). A decoy that is open to the internet at home would add little to that and would draw attackers to
the household's address; it is not part of this plan.

## 5. Order and what counts

| Part | Days | What happens |
|---|---|---|
| A. Rehearsal | 1 | every device is counted; the ads and trackers visit; one attack of each kind is run once |
| B. Development | 2 to 9 | every attack in several variants. Misses are studied, rules improved, attacks repeated |
| C. Test | 10 to 14 | the rules are frozen. Variants that part B never used, at times drawn before |

- **Detection, part C:** at least 10 runs of each group. A group passes with 9 of 10 caught by a rule that names the right device within 15 minutes. Every miss is listed.
- **Alerts on everyday devices, all parts:** counted for each rule and device-day (24 hours of connected time). The bar of docs 111 to 115 is 0.14; to show it, a rule needs 21.4 device-days
  without an alert, 33.9 with one, 45.0 with two (Poisson, one-sided 95%). Five Apple devices give at most 70 in 14 days, and the Watch less, because it often uses the iPhone's
  connection. With fewer: no verdict. Parts B and C are reported apart, because the rules change in B.
- An alert is not a false alarm if it is on an attacking or attacked board at the time of the attack, or if the owner and the log show a real cause.
- **Validity:** a day with a restart or more than 0.1% lost frames is reported apart.

## 6. What it cannot show

One home, one set of mostly Apple devices, no Windows or Android, no games console. A pass says "quiet in this home", not "quiet everywhere". Most web traffic is encrypted, so the web lens
sees little of it. Attacks that we choose ourselves show whether known techniques are noticed, not what an unknown attacker would do.

## 7. Before a start

1. HomePods: agreement on the build, the connected-minutes counter and the bench time. Kernel changes need the operator's yes in their session.
2. The attack scripts and the stand-in servers are written and tried in the virtual lab on the Mac first. Each tool is named, and the operator approves the downloads.
3. The segment is checked: from the attacking board, the everyday devices, the household's network and the internet cannot be reached.
4. A new agreement for this test. Each adult whose device takes part says yes after being told what is counted, for how long, and that attacks run on the same router. A child's device takes
   part only with a parent's yes. Anyone can stop at any time, without a reason, by disconnecting and saying so; the counts of that device are then deleted, in the event log's export and in
   the results. Totals already published stay. The event log inside the CM5 is erased by a factory reset after the test; whether one device's entries can be removed earlier is a question to HomePods.
5. The operator's yes for the start date, for these attacks and these boards. Before part C, the rules, variants, times and build are recorded here.

## First run in the virtual lab (2026-12-27)

The attacks were run between containers on the Mac and replayed through the kernel's detection code. Results and gaps: doc 119, sections 4 and 5. This does not replace the test on the CM5: no radio, no real
devices and one run per attack.
