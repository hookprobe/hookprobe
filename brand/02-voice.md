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
| **Marketing site and campaigns** | A buyer scanning, with five seconds | Understand one claim and believe it | You for the reader; HookProbe OS as the subject; present tense | Headline 8 words, lead 30, paragraph 60 | One claim per section, with one proof next to it: a number, a real screenshot or a link. No superlatives. The word pre-release sits next to every availability claim until general availability. |
| **Sales decks and one-pagers** | An evaluator who must retell it to someone else | Repeat the argument without us in the room | You; present tense | One idea and 30 words per slide | The slide title is the takeaway as a full sentence. Every number has a source and a date. Compare mechanisms, never vendors by name. |
| **Product interface** | An operator in the middle of a task, perhaps during an incident | Act correctly without reading twice | Imperative for actions; present tense; you only when needed | Label 3 words, message 2 sentences | Sentence case. No exclamation marks, no please, no jokes. A button names its action and its object. Numbers carry units; times carry UTC. |
| **Errors and alerts** | An operator who has just been interrupted | Know what happened, why, and what to do next | Past tense for the event, imperative for the fix | 3 short sentences | What happened, then why, then the next step. Name the object. State what still works. Never blame the operator. The severity word matches the severity token. |
| **Command line and logs** | An engineer at a terminal, and a script | Parse it by eye and by program | No person; terse present tense | One line per event | Lower-case prefix: error:, warning:, ok. Stable wording. Meaning never rests on colour alone; honour NO_COLOR. Exit codes are documented; a --json flag serves machines. The lockup prints once, at start, or not at all. |
| **Technical documentation and ADRs** | An engineer who will build on it or audit it | Do the task or verify the claim | You and the imperative for procedures; present tense; active voice | One task per page | State what is implemented and what is roadmap. Show the command and the expected output. Sentence-case headings. Link the gate or test that proves a claim. |
| **Release notes and security advisories** | An operator deciding whether to update now | Know what changed and whether to act | Past tense for changes, imperative for actions | One line per change | Advisories give affected versions, impact, fix, workaround and credit. No minimizing words such as minor or just. |
| **Social and community** | A practitioner scrolling | Learn one fact worth a click | You; present tense | One fact, one link | Real screenshots only. No engagement bait, no emoji as bullets, two hashtags at most. |
<!-- END GENERATED:contexts -->

## Names

<!-- BEGIN GENERATED:terms -->
| Write | What it is | Never write |
|---|---|---|
| **HookProbe** | The brand, owned by FORENSICS SRL. Also the short name once HookProbe OS has been named in full. | Hookprobe, HOOKPROBE, Hook Probe, Hook-Probe |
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
| **evidence graph** | The one graph that links device, packet, connection, threat, incident and report. A common noun: lower case. | Evidence Graph |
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
| AI-powered, AI-driven, powered by AI, autonomous SOC, self-driving | The AI planner assists and never enforces. A vague AI claim hides that design and reads as hype. | Say what the AI does, what it cannot do, and its status: a change is shown as a plan, you approve it, and the deterministic reconciler applies it. |
| Oops, Uh-oh, Whoops, Something went wrong | Charm during a failure reads as carelessness, and it tells the operator nothing. | What happened, why, and the next step. |
| open source, open-source | HookProbe software is source-available under HRL-1.0, which is not an open-source licence. The wrong word is a legal problem. | Write source-available for HookProbe software. Third-party components and the published hardware designs keep their own, correctly named licences. |
| Autonomous SOC Platform | A retired line. Autonomous contradicts the operator-in-command design. | Use a line from the tagline table. |
| whitelist, blacklist, master/slave, sanity check, man-in-the-middle | Inexact, and each has a term that names the thing. | allowlist, blocklist, primary and replica, quick check, on-path attacker. |
| before it's too late, hackers are coming, cyber war | Fear sells once and costs trust. | What happened, what it means, and what to do. |
| say so in plain language, say what you want in plain language, state the outcome you want | No AI planner runs on the device yet: it answers that none is configured. Planned work is never written as if it exists. | Every change is shown as a plan first, and applied only when you approve it. |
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
| **Retired** | Do not mention it, except in history | V1 products, protocols and tiers |
<!-- END GENERATED:claims -->

## Error messages

Four parts, in this order: what happened, why, what still works, what to do next. Name the object.

> Settings not saved. The device lost its connection. It is still using your last settings. Check the cable, then save again.

## Right and wrong

<!-- BEGIN GENERATED:scenarios-voice -->
| Situation | Right | Wrong | Reason |
|---|---|---|---|
| Describing how strong the protection is | Boot images are verified against Ed25519 and SLH-DSA signatures. An image that fails the check is refused. | Military-grade, unhackable protection. | A security reader discounts every absolute. A mechanism can be checked. |
| Describing the licence | Source-available. Free for your household and for non-commercial research; a commercial licence for everyone else. | Free and open source. | HRL-1.0 is not an open-source licence. The wrong word is a legal and a trust problem. |
| Describing what the AI does | Every change is shown as a plan, and you approve it. An AI planner that writes such a plan is planned; it will never enforce. | Our autonomous AI stops attacks for you. | The AI planner is never in the enforcement path. Overclaiming autonomy misstates the safety design. |
| Naming a hardware model | HookProbe OS on Guardian hardware. | Guardian OS; the Fortress software. | There is one operating system. Hardware names are not software names. |
| Stating how mature the product is | Pre-release. The release gate and its open items are public in the README. | Production-ready and enterprise-proven. | The readiness score is published. A claim above it is refuted by our own repository. |
| Comparing with other products | No cloud tenant and no query language: open the alert and read the evidence. | Better than the market leaders. | Name our mechanism, not their weakness. Unverified comparisons are a legal risk and age badly. |
| Reporting a detection | 214 connections to 3 new countries in 10 minutes from printer-2. | Suspicious activity detected! | A number, an object and a time window let the operator act. |
| Talking about compliance | Radio, safety and CRA conformity are open items on the public release gate. | CRA compliant. Certified secure. | Claim a certificate only when it has been issued. |
| A feature tested only in QEMU | "Works in QEMU. Not yet run on hardware." | "Supported" | Readers plan around the word "supported" |
| Save failed | "Settings not saved. The device is still using your last settings. Check the connection and try again." | "Oops! Something went wrong." | The operator needs the state and the next step |
| A quiet day | "No threats detected in the last 24 hours" | "You are 100% protected" | We can report what we saw, not what is impossible |
<!-- END GENERATED:scenarios-voice -->
