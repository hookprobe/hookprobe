<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Voice

Write as a good engineer talks to a neighbour: plain, exact and kind. Put the point in the first sentence. One idea a
sentence, 25 words at most. If a technical term is needed, explain it the first time.

## Traits

<!-- BEGIN GENERATED:traits -->
| Trait | Means | Do | Don't |
|---|---|---|---|
| **Precise** | Numbers, names and mechanisms, not adjectives. | Blocked 214 SYN packets from 203.0.113.7 in 2 s. | Blocked some suspicious traffic. |
| **Calm** | Steady when the network is not. The worse the news, the plainer the sentence. | Critical: printer-2 is contacting a known command server. Quarantine it? | URGENT!!! Your network is under attack! |
| **Candid** | Says what is unfinished and what it cannot see, before the reader finds out. | Local retention: 9 days. Older events are gone unless you offload them. | Unlimited history. |
| **Plain** | Short words, one idea per sentence, no vendor dialect. | Pick the change. Review the plan. Apply it. | Leverage intent-based orchestration to seamlessly empower your SOC. |
<!-- END GENERATED:traits -->

## Writing rules

<!-- BEGIN GENERATED:writing -->
| Topic | Rule | Right | Wrong |
|---|---|---|---|
| **Spelling** | British English with Oxford -ize. Code, tokens and CSS keep the spelling of their platform. | behaviour, colour, licence (noun), license (verb), organization; `--hp-color-brand-primary` | behavior, license fee, organisation in one file and organization in the next |
| **Capitals** | Sentence case for headings, buttons, labels and table headers. Capitals only for proper names and the names in the terminology table. | Quarantine device; Production readiness | Quarantine Device; PRODUCTION READINESS |
| **Numbers and units** | Numerals for everything measured. A space before the unit, the per cent sign included. Comma for thousands, point for decimals. | 1,284 flows, 3.2 GB, 14 ms, 74 % | twelve hundred flows, 3.2GB, 74% |
| **Dates and time** | ISO 8601 dates, the 24-hour clock, and UTC named. Relative time only next to the absolute time. | 2026-12-27 14:02 UTC | 12/27/26 2:02 PM; 5 minutes ago with nothing else |
| **Punctuation** | Serial comma in lists of three or more. No exclamation marks. A colon, not a dash, before an explanation. An ellipsis only for work in progress or truncation. | Senzorium observes, NAPSE detects, and HYDRA enriches. Verifying… | Update complete! Loading... |
| **Person and voice** | You for the reader. The product is the subject of its own actions. We only for commitments the company makes. Active voice; passive when the actor is the system and does not matter. | HookProbe OS verifies the image before it boots. The image was rejected. | We verify your image. A rejection of the image has been performed. |
| **Abbreviations** | Spell out on first use, except SOC, IDS, IPS, TLS, DNS, API, CPU, VM and AI. No Latin shorthand. | for example; that is | e.g.; i.e.; etc. |
| **Inclusive and exact terms** | Use the term that names the thing. Singular they. No idioms that need a culture to decode. | allowlist, blocklist, primary and replica, on-path attacker, quick check | whitelist, blacklist, master and slave, man-in-the-middle, sanity check |
| **Links and code** | Link text names the destination. Commands, paths, flags and tokens are in the code face. Interface element names are bold in documentation. | See the gate status. Run `tools/ci/gates.sh g0`. Select **Quarantine**. | Click here. Run the gates script. |
| **Severity words** | Exactly five, in this order, capitalized as labels: Critical, High, Medium, Low, Info. No synonyms. | High: 3 devices | Severe, Urgent, Major, P1 |
<!-- END GENERATED:writing -->

## By context

<!-- BEGIN GENERATED:contexts -->
| Context | Reader | Goal | Person and tense | Length | Rules |
|---|---|---|---|---|---|
| **Marketing site and campaigns** | A buyer scanning, with five seconds | Understand one claim and believe it | You for the reader; HookProbe OS as the subject; present tense | Headline 8 words, 12 at the top of a page; lead 30, paragraph 60 | One claim per section, with one proof next to it: a number, a real screenshot or a link. No superlatives. The word pre-release sits next to every availability claim until general availability. |
| **Sales decks and one-pagers** | An evaluator who must retell it to someone else | Repeat the argument without us in the room | You; present tense | One idea and 30 words per slide | The slide title is the takeaway as a full sentence. Every number has a source and a date. Compare mechanisms, never vendors by name. |
| **Product interface** | An operator in the middle of a task, perhaps during an incident | Act correctly without reading twice | Imperative for actions; present tense; you only when needed | Label 3 words, message 2 sentences | Sentence case. No exclamation marks, no please, no jokes. A button names its action and its object. Numbers carry units; times carry UTC. |
| **Errors and alerts** | An operator who has just been interrupted | Know what happened, why, and what to do next | Past tense for the event, imperative for the fix | 4 short sentences | What happened, then why, then what still works, then the next step. Name the object. Never blame the operator. The severity word matches the severity token. |
| **Command line and logs** | An engineer at a terminal, and a script | Parse it by eye and by program | No person; terse present tense | One line per event | Lower-case prefix: error:, warning:, ok. Stable wording. Meaning never rests on colour alone; honour NO_COLOR. Exit codes are documented; a --json flag serves machines. The lockup prints once, at start, or not at all. |
| **Technical documentation and ADRs** | An engineer who will build on it or audit it | Do the task or verify the claim | You and the imperative for procedures; present tense; active voice | One task per page | State what is implemented and what is roadmap. Show the command and the expected output. Sentence-case headings. Link the gate or test that proves a claim. |
| **Release notes and security advisories** | An operator deciding whether to update now | Know what changed and whether to act | Past tense for changes, imperative for actions | One line per change | Advisories give affected versions, impact, fix, workaround and credit. No minimizing words such as minor or just. |
| **Social and community** | A practitioner scrolling | Learn one fact worth a click | You; present tense | One fact, one link | Real screenshots only. No engagement bait, no emoji as bullets, two hashtags at most. |
<!-- END GENERATED:contexts -->

## Names

<!-- BEGIN GENERATED:terms -->
| Write | What it is | Never write |
|---|---|---|
| **HookProbe** | The brand, owned by FORENSICS SRL. Also the short name once HookProbe OS has been named in full. It is not a company: no contract, invoice or legal text names it as a party, and no company form stands behind it. | Hookprobe, HOOKPROBE, Hook Probe, Hook-Probe, HookProbe B.V., HookProbe BV, HookProbe OÜ, HookProbe SRL, HookProbe Ltd, HookProbe Limited, HookProbe Inc, HookProbe LLC, HookProbe GmbH, HookProbe Technologies |
| **HookProbe OS** | The software. Always this name, on every platform. Written in full on first mention. | HookProbeOS, HookProbe-OS, Hookprobe OS, HookProbe Os, HookprobeOS |
| **Mission Control** | The operator console of HookProbe OS, served by the device. | Mission control, mission control, MissionControl |
| **heqk** | The microkernel under HookProbe OS. Always lower case, also in headings; reword a sentence so it does not start with it. | HEQK, Heqk |
| **Senzorium** | The observation module: capture, flows, host telemetry, log ingest. | SENZORIUM, Sensorium |
| **NAPSE** | The network intrusion detection and prevention sensor. | Napse |
| **AEGIS** | The deterministic reconciler and its optional AI planner. | Aegis |
| **HYDRA** | The threat-intelligence and enrichment pipeline. | Hydra |
| **QSecBit** | The composite cyber-resilience score. | QSECBIT, Qsecbit, QSecbit, QsecBit |
| **Platform Manifest** | The signed record of what a device can do. Capitalized when it names that record. | none |
| **Supervisor** | The module that resolves what each module requires and grants. | none |
| **evidence graph** | The one graph that links threats, devices and connections. Packets and reports are planned. A common noun: lower case. | Evidence Graph |
| **Telemetry Fabric** | The shared stream of events and logs. | telemetry fabric |
| **AI Copilot** | The assistant available in every workspace. | AI Co-pilot, Ai Copilot |
| **Workspace names** | Mission Control, Workspace, Observe, Detect, Investigate, Protect, Network/Gateway, Automate, Intelligence, Customers, Business, Knowledge, Administration, AI Copilot. Capitalized when they name the workspace. | none |
| **Guardian, Fortress, Virtual, Cloud** | Names of hardware and deployment targets. Never names of software: write HookProbe OS on Guardian. | Guardian OS, Fortress OS, Guardian software, Fortress software |
| **HookProbe OS v0.0-26 "Zamolxis"** | The release name pattern: version as v, major, point, minor, hyphen, number, then the codename in double quotes. | none |
| **FORENSICS SRL** | The company that owns HookProbe. Capitals as registered. | Forensics SRL, Forensics S.R.L., FORENSICS S.R.L. |
| **HookProbe Home and Research License 1.0** | The licence of all HookProbe software. Short form HRL-1.0. The proper name keeps its own spelling. | HookProbe Home and Research Licence |
| **source-available** | How the licence is described: the source can be read and audited; use is licensed. | none |
| **Jet Black, Emerald Depths, Emerald, Sunlit Clay, Raspberry** | The five brand colours by name. Their values live in `tokens.json`; never write one from memory. | none |
<!-- END GENERATED:terms -->

## Words we do not use

<!-- BEGIN GENERATED:banned -->
| Do not write | Why | Write instead |
|---|---|---|
| unhackable, hack-proof, bulletproof, impenetrable, 100% secure, fully secure, military-grade, bank-grade, zero risk, guaranteed protection | No system is. One absolute costs the trust of every reader who knows that. | Name the mechanism and how it is verified: what is signed, what is checked, and what happens when the check fails. |
| next-gen, next-generation, revolutionary, game-changing, world-class, best-in-class, cutting-edge, state-of-the-art, industry-leading, unparalleled, unrivalled | A superlative carries no information and sounds like every other vendor. | State the fact and the number, and let the reader conclude. |
| seamless, seamlessly, effortless, effortlessly, frictionless, turnkey, synergy, holistic, leverage | Filler. It promises a feeling and describes nothing. | Say what the reader does and how many steps it takes. |
| AI-powered, AI-driven, powered by AI, autonomous SOC, self-driving | The AI planner assists and never enforces. A vague AI claim hides that design and reads as hype. | Say what the AI does, what it cannot do, and its status: an AI planner that proposes changes for you to approve is planned; it will never enforce. |
| Oops, Uh-oh, Whoops, Something went wrong | Charm during a failure reads as carelessness, and it tells the operator nothing. | What happened, why, and the next step. |
| open source, open-source | HookProbe software is source-available under HRL-1.0, which is not an open-source licence. The wrong word is a legal problem. | Write source-available for HookProbe software. Third-party components and the published hardware designs keep their own, correctly named licences. |
| Autonomous SOC Platform | A retired line. Autonomous contradicts the operator-in-command design. | Use a line from the tagline table. |
| whitelist, blacklist, master/slave, sanity check, man-in-the-middle | Inexact, and each has a term that names the thing. | allowlist, blocklist, primary and replica, quick check, on-path attacker. |
| before it's too late, hackers are coming, cyber war | Fear sells once and costs trust. | What happened, what it means, and what to do. |
| say so in plain language, say what you want in plain language, state the outcome you want | No AI planner runs on the device yet: it answers that none is configured. Planned work is never written as if it exists. | Every permanent rule you make is shown as a plan first, and applied only when you approve it. |
| every change is shown as a plan, every change as a plan, see the plan before anything changes | Only a permanent rule gets a plan from the device. A restart, an update or a hold is explained and confirmed, and a clear attack is stopped without asking. | Every permanent rule you make is shown as a plan first, and applied only when you approve it. |
| 469K, 7-POD, XDP/eBPF kernel reflex | It describes HookProbe 5, which HookProbe OS replaced, or a figure that no test supports. | A claim that is true today, with its status and its source. |
<!-- END GENERATED:banned -->

## How to state a claim

<!-- BEGIN GENERATED:claims -->
| Claim status | Write | What it means |
|---|---|---|
| **Proven on hardware** | "Works on CM5", with the date or the evidence link | A recorded test passed on the real device |
| **Tested in QEMU** | "Works in QEMU. Not yet run on hardware." | The gate is green in emulation only |
| **Built, not proven** | "Built. Not yet tested end to end." | Code exists; nobody may plan around it |
| **Planned** | "Planned" | A roadmap item. Never in the present tense |
| **Read at the source** | The sentence, with the link and the day it was read | A fact about somebody else, from their own page. Read it again every 30 days |
| **Retired** | Do not mention it, except in history | V1 products, protocols and tiers |
<!-- END GENERATED:claims -->

### What we may say today

Each row is a record in [`records/claims/`](records/claims/). Use its sentence as it is, with the status beside it. A row in `review` waits for the operator: do not
publish it yet. A `restricted` row may be used only as its last column says. If you need a sentence that is not here, find the proof first and add a record ([the format](08-brand-brain.md)).

<!-- BEGIN GENERATED:claim-records -->
| Id | What we may say | Status | Proof | State |
|---|---|---|---|---|
| `alert-export` | HookProbe OS sends its alerts to your own syslog server or signed webhook, only if you set one. | Proven on hardware | [2026-11-10](../docs/design/metal-evidence/20261110-batch34-35.md), [2026-11-14](../docs/design/metal-evidence/20261114-late.md) | approved |
| `alerts-survive-power-cut` | The sealed alert log of HookProbe OS survives a power cut. | Proven on hardware | [2026-11-24](../docs/design/metal-evidence/20261124-presoak-e2e-cand-e478bca62.md), [2026-11-10](../docs/design/metal-evidence/20261110-batch30.md) | approved |
| `arp-spoofing-detection` | HookProbe OS notices ARP spoofing on your network and names the device behind it. | Proven on hardware | [2026-12-09](../docs/design/metal-evidence/20261209-osi-inspection-metal.md) | approved |
| `beaconing-and-generated-names` | HookProbe OS notices connections that repeat at a steady interval, and name lookups that look machine-made. | Proven on hardware | [2026-12-09](../docs/design/metal-evidence/20261209-osi-inspection-metal.md) | approved |
| `brute-force-detection` | HookProbe OS notices repeated login attempts on a service. | Proven on hardware | [2026-11-08](../docs/design/metal-evidence/20261108-lan-client-ja4.md) | approved |
| `console-on-the-device` | Mission Control is served by the device itself and opens in your browser. | Proven on hardware | [2026-11-29](../docs/design/metal-evidence/20261129-sec03-mc-e2e.md) | approved |
| `device-names` | HookProbe OS names the devices on your network from what they announce and the maker of their network card. | Proven on hardware | [2026-11-08](../docs/design/metal-evidence/20261108-batch2-detection.md), [2026-11-24](../docs/design/metal-evidence/20261124-presoak-e2e-cand-e478bca62.md) | approved |
| `dns-filter-bypass-detection` | HookProbe OS notices a device that goes around the DNS filter to reach a blocked name. | Proven on hardware | [2026-11-08](../docs/design/metal-evidence/20261108-lan-client-ja4.md), [2026-12-09](../docs/design/metal-evidence/20261209-osi-inspection-metal.md) | approved |
| `dns-filter-bypass-refused` | HookProbe OS refuses an HTTPS connection to a name that the device's DNS filter blocks, unless it uses HTTP/3 or hides the name. | Proven on hardware | [2026-11-10](../docs/design/metal-evidence/20261110-batch34-35.md), [2026-11-24](../docs/design/metal-evidence/20261124-presoak-e2e-cand-e478bca62.md) | approved |
| `dns-filter-levels` | Shield, the DNS filter of HookProbe OS, can use a different level for each device. | Proven on hardware | [2026-11-24](../docs/design/metal-evidence/20261124-presoak-e2e-cand-e478bca62.md) | approved |
| `hold-a-device` | With HookProbe OS you can cut a device off the internet for a limited time, and end that at once. | Proven on hardware | [2026-11-10](../docs/design/metal-evidence/20261110-batch29.md) | approved |
| `inspection-cost` | Inspecting a packet with all detection tiers took about 0.3 µs on one core of a Compute Module 5. | Proven on hardware | [2026-11-21](../docs/design/metal-evidence/20261121-metal-timing-am30s.md) | approved |
| `ipv6-alerts-name-the-device` | An alert about IPv6 traffic names the device behind it, even a device without an IPv4 address. | Proven on hardware | [2026-11-10](../docs/design/metal-evidence/20261110-batch52-53.md) | approved |
| `message-readers-without-kernel-rights` | HookProbe OS reads DNS queries for Shield, reads DHCP requests, and checks the Wi-Fi password at sign-in, all in processes without kernel rights. | Proven on hardware | [2026-11-10](../docs/design/metal-evidence/20261110-batch58.md), [2026-11-11](../docs/design/metal-evidence/20261111-batch59-63.md), [2026-11-20](../docs/design/metal-evidence/20261120-l01-fwfiles-b1.md), [2026-12-08](../docs/design/metal-evidence/20261208-tlshost-lz4-metal.md), [`build.rs`](../os/kernel/arch-aarch64/build.rs) | approved |
| `names-by-device` | HookProbe OS shows which device asked for which name, from its DNS filter and the opening of TLS connections. | Proven on hardware | [2026-11-10](../docs/design/metal-evidence/20261110-batch34-35.md), [`mc-e2e.sh`](../os/kernel/tools/mc-e2e.sh) | approved |
| `no-account-no-cloud` | HookProbe OS detects, alerts and blocks without an account and without a cloud service. | Proven on hardware | [2026-11-24](../docs/design/metal-evidence/20261124-presoak-e2e-cand-e478bca62.md), [`http.rs`](../os/kernel/kernel/src/http.rs) | approved |
| `observe-by-default` | HookProbe OS observes by default, and one separate decision limits or blocks only clear cases such as a confirmed port scan. | Proven on hardware | [2026-12-03](../docs/design/metal-evidence/20261203-gate-r-ap-full-rows.txt) | approved |
| `port-scan-detection` | HookProbe OS notices port scans, including NULL, FIN, Xmas and SYN-FIN probes. | Proven on hardware | [2026-12-03](../docs/design/metal-evidence/20261203-gate-r-ap-full-rows.txt), [2026-12-09](../docs/design/metal-evidence/20261209-osi-inspection-metal.md) | approved |
| `post-quantum-https` | Mission Control accepts HTTPS with a hybrid post-quantum key exchange (X25519MLKEM768). | Proven on hardware | [2026-11-29](../docs/design/metal-evidence/20261129-sec03-mc-e2e.md) | approved |
| `router-and-access-point` | HookProbe OS works as a router and Wi-Fi access point, over DHCP or PPPoE, with IPv4 and IPv6. | Proven on hardware | [2026-11-24](../docs/design/metal-evidence/20261124-presoak-e2e-cand-e478bca62.md), [2026-11-06](../docs/design/heqk-peer-review-2026-11-06.md) | approved |
| `rules-in-standard-bpf` | HookProbe OS runs its packet rules in the standard BPF instruction set (RFC 9669), with a verifier and a compiler of its own. | Proven on hardware | [2026-11-09](../docs/design/metal-evidence/20261109-detection-network-series.md), [`PREVAIL verifier: statically proves rule memory-safety`](../os/kernel/validate.sh), [`bpf_jit.rs`](../os/kernel/arch-aarch64/src/bpf_jit.rs) | approved |
| `runs-without-linux` | HookProbe OS runs on a Raspberry Pi Compute Module 5 with its own kernel, heqk, and no Linux. | Proven on hardware | [2026-11-27](../docs/design/metal-evidence/20261127-rel05-soak72-cand-23c611eb8.md), [`ARCHITECTURE.md`](../os/kernel/ARCHITECTURE.md) | approved |
| `settings-encrypted` | HookProbe OS stores its settings encrypted on the device. | Proven on hardware | [2026-11-28](../docs/design/metal-evidence/20261128-postsoak-r0-setup-w04-j5.md), [2026-11-13](../docs/design/metal-evidence/20261113-mb14.md) | approved |
| `signed-rule-packs` | HookProbe OS loads new detection rules as a signed pack, without a restart. | Proven on hardware | [2026-11-29](../docs/design/metal-evidence/20261129-det02-health-counters.md), [`[P-rulepack] PASS`](../os/kernel/validate.sh) | approved |
| `signed-settings` | Once you enrol your key, internet settings must carry its signature, and a change that breaks the connection reverts by itself. | Proven on hardware | [2026-11-11](../docs/design/metal-evidence/20261111-batch59-63.md), [2026-11-28](../docs/design/metal-evidence/20261128-postsoak-r0-setup-w04-j5.md) | approved |
| `signed-start` | HookProbe OS checks two signatures, Ed25519 and SLH-DSA, on its image at every start, and refuses a corrupted update. | Proven on hardware | [2026-11-10](../docs/design/metal-evidence/20261110-ota-a1.md), [2026-11-13](../docs/design/metal-evidence/20261113-mb16-ota.md) | approved |
| `signed-threat-lists` | HookProbe OS compares addresses and TLS fingerprints (JA4) with signed threat lists, and decrypts nothing. | Proven on hardware | [2026-12-09](../docs/design/metal-evidence/20261209-osi-inspection-metal.md), [2026-11-08](../docs/design/metal-evidence/20261108-batch2-detection.md) | approved |
| `update-goes-back` | An update of HookProbe OS starts as a trial, and the device returns to the previous version if the trial fails. | Proven on hardware | [2026-11-13](../docs/design/metal-evidence/20261113-mb16-ota.md), [2026-11-10](../docs/design/metal-evidence/20261110-batch29.md) | approved |
| `wifi-to-wifi-traffic` | HookProbe OS also inspects what one device on its Wi-Fi sends to another, because it passes that traffic on itself. | Proven on hardware | [2026-11-09](../docs/design/metal-evidence/20261109-detection-network-series.md), [2026-11-10](../docs/design/metal-evidence/20261110-batch29.md) | approved |
| `works-without-internet` | When the internet connection fails, HookProbe OS keeps the local network and Mission Control running. | Proven on hardware | [2026-11-10](../docs/design/metal-evidence/20261110-batch30.md) | approved |
| `alert-with-evidence` | Mission Control shows the rule, the device and the traffic behind an alert. | Tested in QEMU | [`[P-mc] PASS`](../os/kernel/validate.sh), [`ui-check.mjs`](../os/kernel/tools/mc-e2e/ui-check.mjs) | approved |
| `alerts-as-ocsf` | HookProbe OS can send its alerts as JSON in the open OCSF schema. | Tested in QEMU | [`[P-siem] PASS`](../os/kernel/validate.sh) | approved |
| `behaviour-change-detection` | HookProbe OS notices when a single-purpose device, such as a camera or a printer, starts to use a new kind of service. | Tested in QEMU | [`[P-devbase] PASS`](../os/kernel/validate.sh) | approved |
| `bulk-uploads-and-dns-tunnels` | HookProbe OS notices bulk uploads and data hidden in DNS names. | Tested in QEMU | [`[P8-l7b] PASS`](../os/kernel/validate.sh), [`[P-dga] PASS`](../os/kernel/validate.sh) | approved |
| `device-access-rules` | In HookProbe OS you can give each device its own access: full, internet only, local only or quarantine. | Tested in QEMU | [`[P-devpolicy] PASS`](../os/kernel/validate.sh) | approved |
| `device-history` | For a device behind an alert, Mission Control shows the addresses it tried to reach and domains it asked for, up to seven days back. | Tested in QEMU | [`mc-e2e.sh`](../os/kernel/tools/mc-e2e.sh) | approved |
| `fake-network-services-detection` | HookProbe OS notices a device that poses as your router or DHCP server, or that claims another device's IPv6 address. | Tested in QEMU | [`[P-drop-events] PASS`](../os/kernel/validate.sh), [`[P-nd-watch] PASS`](../os/kernel/validate.sh), [`[P-dhcp-watch] PASS`](../os/kernel/validate.sh) | approved |
| `health-score` | QSecBit turns recent alerts and their severity into one score for your network. | Tested in QEMU | [`[P-mc] PASS`](../os/kernel/validate.sh), [`[P8-plane] PASS`](../os/kernel/validate.sh) | approved |
| `holds-with-time-left` | Mission Control lists every device you isolate and every address you hold, with the time left. | Tested in QEMU | [`mc-e2e.sh`](../os/kernel/tools/mc-e2e.sh), [`App.tsx`](../os/mission-control/src/components/App.tsx), [`actions.rs`](../os/kernel/kernel/src/actions.rs) | approved |
| `lateral-movement-detection` | HookProbe OS notices when one device tries to reach many others inside your network. | Tested in QEMU | [`[P-lateral6] PASS`](../os/kernel/validate.sh), [`[P8-l7b] PASS`](../os/kernel/validate.sh) | approved |
| `name-let-through-for-an-hour` | If Shield, the DNS filter of HookProbe OS, blocks a name that you need, you can let it through for an hour. | Tested in QEMU | [`[P-shield] PASS`](../os/kernel/validate.sh), [`shield.rs`](../os/kernel/kernel/src/shield.rs), [`ShieldApp.tsx`](../os/mission-control/src/components/ShieldApp.tsx) | approved |
| `new-connections-limited-in-a-flood` | HookProbe OS limits new connections during a flood, and stops limiting by itself. | Tested in QEMU | [`[P8-synsrc] PASS`](../os/kernel/validate.sh) | approved |
| `new-devices-wait` | When HookProbe OS is your router, you can keep new devices on internet-only access, or in quarantine, until you approve them. | Tested in QEMU | [`[P-newdev] PASS`](../os/kernel/validate.sh), [`[P-newdev-fwd] PASS`](../os/kernel/validate.sh), [`NewDevicesChange.tsx`](../os/mission-control/src/components/NewDevicesChange.tsx) | approved |
| `private-answers-in-dns` | HookProbe OS notices when a public name is answered with a private address, such as those in your own network. | Tested in QEMU | [`[P-dns-private] PASS`](../os/kernel/validate.sh) | approved |
| `rule-shown-as-plan` | Every permanent rule you make is shown as a plan first, and applied only when you approve it. | Tested in QEMU | [`[P-ownerapi] PASS`](../os/kernel/validate.sh), [`ownerRules.ts`](../os/mission-control/src/store/ownerRules.ts), [`OwnerChangePlan.tsx`](../os/mission-control/src/components/OwnerChangePlan.tsx) | approved |
| `slow-scan-detection` | HookProbe OS notices a device that slowly tries many internet addresses that never answer. | Tested in QEMU | [`[P-slowsweep] PASS`](../os/kernel/validate.sh) | approved |
| `who-signed-in` | Mission Control shows who signed in, from which address and which actions they took, up to seven days back. | Tested in QEMU | [`mc-e2e.sh`](../os/kernel/tools/mc-e2e.sh) | approved |
| `connections-to-the-internet` | HookProbe OS lists the current IPv4 connections between your devices and the internet, with the bytes in each direction. | Built, not proven | [`http.rs`](../os/kernel/kernel/src/http.rs), [`mcstate.rs`](../os/kernel/kernel/src/mcstate.rs) | approved |
| `kept-detections-in-view` | Mission Control shows how many detections the device keeps, and how many of them survive a restart. | Built, not proven | [`ObserveApp.tsx`](../os/mission-control/src/components/ObserveApp.tsx) | approved |
| `signing-key-in-your-browser` | Your signing key is made in your browser, the device never receives it, and the backup you download is encrypted. | Built, not proven | [`SigningKeyPanel.tsx`](../os/mission-control/src/components/SigningKeyPanel.tsx) | approved |
| `planned-ai-planner` | An AI planner that proposes changes for you to approve is planned; it will never enforce. | Planned | [`README.md`](../README.md) | approved |
| `planned-other-hardware` | Support for RK3588 boards, x86 mini PCs and cloud images is planned. | Planned | [`README.md`](../README.md), [`heqk-everywhere-report-2026-10-09.md`](../docs/design/heqk-everywhere-report-2026-10-09.md) | approved |
| `planned-outside-sources` | Outside threat feeds such as MISP and TAXII, and logs from your other machines, are planned. | Planned | [`mission-control-ui-requirements.md`](../docs/design/mission-control-ui-requirements.md), [`hookprobe-high-level-design.md`](../docs/design/hookprobe-high-level-design.md) | approved |
| `planned-several-devices` | Sharing detections between devices, and one view over several devices, are planned. | Planned | [`README.md`](../README.md) | approved |
| `planned-traffic-copy` | Watching a copy of the traffic, from a mirror port of your switch, is planned. | Planned | [`BuildPlan.md`](../docs/roadmap/BuildPlan.md) | approved |
| `about-crowdsec` | CrowdSec is open source under the MIT licence and covers intrusion detection and prevention. | Read at the source | [github.com](https://github.com/crowdsecurity/crowdsec), 2026-12-29 | approved |
| `about-elastic-security` | Elastic Security runs in the cloud, on your own premises and in air-gapped networks. | Read at the source | [www.elastic.co](https://www.elastic.co/security), 2026-12-29 | approved |
| `about-ossec` | OSSEC is an open-source intrusion detection system for hosts. | Read at the source | [www.ossec.net](https://www.ossec.net/), 2026-12-29 | approved |
| `about-snort` | Snort is an open-source intrusion prevention system that can run inline. | Read at the source | [www.snort.org](https://www.snort.org/), 2026-12-29 | approved |
| `about-suricata` | Suricata is an open-source engine that detects, prevents and monitors on the network. | Read at the source | [github.com](https://github.com/OISF/suricata), 2026-12-29 | approved |
| `about-wazuh` | Wazuh is free and open source, and puts an agent on each system it watches. | Read at the source | [github.com](https://github.com/wazuh/wazuh), 2026-12-29 | approved |
<!-- END GENERATED:claim-records -->

## Error messages

Four parts, in this order: what happened, why, what still works, what to do next. Name the object.

> Settings not saved. The device lost its connection. It is still using your last settings. Check the cable, then save again.

## Right and wrong

<!-- BEGIN GENERATED:scenarios-voice -->
| Situation | Right | Wrong | Reason |
|---|---|---|---|
| Describing how strong the protection is | Boot images are verified against Ed25519 and SLH-DSA signatures. An image that fails the check is refused. | Military-grade, unhackable protection. | A security reader discounts every absolute. A mechanism can be checked. |
| Describing the licence | Source-available. Free for your household and for non-commercial university research; a commercial licence for everyone else. | Free and open source. | HRL-1.0 is not an open-source licence. The wrong word is a legal and a trust problem. |
| Describing what the AI does | An AI planner that proposes changes for you to approve is planned; it will never enforce. | Our autonomous AI stops attacks for you. | The AI planner is never in the enforcement path. Overclaiming autonomy misstates the safety design. |
| Naming a hardware model | HookProbe OS on Guardian hardware. | Guardian OS; the Fortress software. | There is one operating system. Hardware names are not software names. |
| Stating how mature the product is | Pre-release. The release gate and its open items are public in the README. | Production-ready and enterprise-proven. | The readiness score is published. A claim above it is refuted by our own repository. |
| Comparing with other products | No cloud tenant and no query language: open the alert and read the evidence. | Better than the market leaders. | Name our mechanism, not their weakness. Unverified comparisons are a legal risk and age badly. |
| Reporting a detection | 214 connections to 3 new countries in 10 minutes from printer-2. | Suspicious activity detected! | A number, an object and a time window let the operator act. |
| Talking about compliance | Radio, safety and CRA conformity are open items on the public release gate. | CRA compliant. Certified secure. | Claim a certificate only when it has been issued. |
| A feature tested only in QEMU | "Works in QEMU. Not yet run on hardware." | "Supported" | Readers plan around the word "supported" |
| Save failed | "Settings not saved. The device is still using your last settings. Check the connection and try again." | "Oops! Something went wrong." | The operator needs the state and the next step |
| A quiet day | "No threats detected in the last 24 hours" | "You are 100% protected" | We can report what we saw, not what is impossible |
<!-- END GENERATED:scenarios-voice -->
