<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Voice

Write as a good engineer talks to a neighbour: plain, exact and kind.

## Rules

1. Put the point in the first sentence.
2. One idea a sentence. Aim for under 20 words; stop at 25.
3. Use the common word. If a technical term is needed, explain it the first time.
4. Use active verbs. Name who does what.
5. Give numbers a unit, a date and a source.
6. Sentence case for headings, buttons and labels.
7. British spelling in prose (licence, colour). Code, commands and quoted text keep their own.
8. No exclamation marks, no emoji, no "simply" or "just".
9. Write dates as 27 December 2026, or 2026-12-27 in data.

## By context

<!-- BEGIN GENERATED:contexts -->
| Context | Reader | Goal | Person and tense | Length | Rules |
|---|---|---|---|---|---|
| **Website** | Someone deciding in a minute | Understand what it is and take one step | You; present tense | Headline up to 10 words, paragraph up to 3 sentences | Benefit, then mechanism, then proof. One call to action per section |
| **Sales deck** | A buyer with a budget question | Agree on the problem and the next step | You and we | One idea a slide, up to 30 words | The title states the conclusion. Label roadmap items as planned |
| **Technical docs** | Someone with a terminal open | Finish a task | You; imperative steps | Sentences up to 25 words | Say what was tested, where and when. Commands can be copied as they are |
| **Mission Control** | An operator, perhaps under stress | Know the state and the next action | You for the operator; the device by name | Labels 1 to 3 words, help up to 2 sentences | Buttons start with a verb. Never show colour without a word or icon |
| **Error message** | Someone who is blocked | Get unblocked | Neutral; never blame | Up to 3 short sentences | What happened, what still works, what to do. No apology, no exclamation mark |
| **Command line** | An engineer or a script | Read it at a glance, or parse it | None | One line per fact | Lower case, no emoji, meaning never by colour alone, non-zero exit on failure |
| **Security notice** | Everyone affected | Know whether to act | We for our mistakes; you for actions | Impact in the first sentence | Who is affected, what to do, what we know, what we do not know yet |
| **Social post** | Someone scrolling | Learn one true thing | We | Up to 280 characters | One fact and one link. No threat news used as bait |
<!-- END GENERATED:contexts -->

## Names

<!-- BEGIN GENERATED:terms -->
| Write | What it is | Never write |
|---|---|---|
| **HookProbe** | The brand, and the short name of the company's work | Hookprobe, HOOKPROBE, Hook Probe, HP in public text |
| **HookProbe OS** | The software, on every platform | HookprobeOS, HookProbeOS, Guardian OS, Fortress OS |
| **Mission Control** | The web interface the device serves | the dashboard (as a name), MissionControl, the portal |
| **AEGIS** | Turns approved intent into system state; an optional AI planner helps, and never enforces | Aegis, the AEGIS AI |
| **NAPSE** | Network threat detection | Napse |
| **HYDRA** | Threat intelligence and enrichment | Hydra |
| **QSecBit** | The security score | Qsecbit, QSECBIT |
| **Senzorium** | Observation and telemetry | Sensorium, SENZORIUM |
| **heqk** | The kernel. Lower case, also at the start of a sentence | HEQK, Heqk |
| **source-available** | How the software is licensed (HookProbe Home and Research License) | open source, open-source, free software |
<!-- END GENERATED:terms -->

## Words we do not use

<!-- BEGIN GENERATED:banned -->
| Do not write | Why | Write instead |
|---|---|---|
| revolutionary, next-generation, cutting-edge, game-changing, world-class | They say nothing a buyer can check | The specific thing it does, and where it was tested |
| unhackable, 100% secure, military-grade, bulletproof, guaranteed protection | No security product can promise this | What it detects or blocks, and the known limits |
| hackers are coming for you, before it's too late, cyber war | Fear sells once and costs trust | What happened, what it means, what to do |
| seamless, leverage, unlock the power of, effortless, AI-powered | It takes up space and hides the mechanism | "Use"; or name what the model does and what it does not |
| open source (about HookProbe OS) | The licence is source-available, and saying otherwise is untrue | Source-available: free for home users and non-commercial university research |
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

## Right and wrong

<!-- BEGIN GENERATED:scenarios-voice -->
| Situation | Right | Wrong | Reason |
|---|---|---|---|
| Describing AI | "The model explains the alert. Policy decides what is blocked." | "AI-powered autonomous defence" | The model is never in the enforcement path |
| A feature tested only in QEMU | "Works in QEMU. Not yet run on hardware." | "Supported" | Readers plan around the word "supported" |
| Save failed | "Settings not saved. The device is still using your last settings. Check the connection and try again." | "Oops! Something went wrong." | The operator needs the state and the next step |
| A quiet day | "No threats detected in the last 24 hours" | "You are 100% protected" | We can report what we saw, not what is impossible |
<!-- END GENERATED:scenarios-voice -->
