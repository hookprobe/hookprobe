<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Storyboards

A pool of film ideas about what HookProbe OS does on a network, and one frame that all of them fit into. Take one, and turn it into a project in [`films/`](../films/).

**In one line:** every storyboard here uses the same dot, the same ring and the same five acts, and every scene stands on something the product does today.

**State: proposed, 2026-12-30.** Nothing here is approved. An idea becomes a film only through the steps of [ADR 0096](../../docs/adr/0096-story-first-creative-work-and-motion.md), D6: the
operator sees the rationale and the rough film, and says yes.

| File | What it is |
|---|---|
| [`lexicon.md`](lexicon.md) | What each thing of a network story looks like: traffic, the device, the inside of the software, the score. One picture for one meaning |
| [`template.md`](template.md) | The five acts, shot by shot, with three slots that a scenario fills |
| [`scenarios.md`](scenarios.md), [`scenarios-2.md`](scenarios-2.md), [`scenarios-3.md`](scenarios-3.md) | Forty-three scenarios for the slots, each with its claim, its fact in the code and its words. The first page has the table of all of them |
| `worked-NAME.md` | All forty-three scenarios worked out shot by shot: the seven answers, every shot with its seconds and its proof, every word with its time. [The clock in the dark](worked-the-clock-in-the-dark.md) (4), [The door gets narrow](worked-the-door-gets-narrow.md) (1), [What a look costs](worked-what-a-look-costs.md) (2), [One number for tonight](worked-one-number-for-tonight.md) (3), [The busy guest](worked-the-busy-guest.md) (15), [The light goes out](worked-the-light-goes-out.md) (11), [An answer nobody asked for](worked-an-answer-nobody-asked-for.md) (5), [The update that went back](worked-the-update-that-went-back.md) (21), [The only way in and out](worked-the-only-way-in-and-out.md) (37), [Names no person would type](worked-names-no-person-would-type.md) (17), [You decide](worked-you-decide.md) (13), [One line changed](worked-one-line-changed.md) (30), [One door, twenty keys](worked-one-door-twenty-keys.md) (6), [Every dot gets a name](worked-every-dot-gets-a-name.md) (16), [The setting that undid itself](worked-the-setting-that-undid-itself.md) (22), [The cable is pulled](worked-the-cable-is-pulled.md) (12), [Between two of your own](worked-between-two-of-your-own.md) (28), [Who asked for that?](worked-who-asked-for-that.md) (32), [The printer goes visiting](worked-the-printer-goes-visiting.md) (7), [Two routers in one house](worked-two-routers-in-one-house.md) (19), [Fifty megabytes in a minute](worked-fifty-megabytes-in-a-minute.md) (34), [The camera learns a new word](worked-the-camera-learns-a-new-word.md) (8), [Names that are not names](worked-names-that-are-not-names.md) (10), [Short of breath](worked-short-of-breath.md) (35), [Closed letters](worked-closed-letters.md) (9), [A new question arrives](worked-a-new-question-arrives.md) (14), [Knocks that nobody makes](worked-knocks-that-nobody-makes.md) (20), [Four kinds of welcome](worked-four-kinds-of-welcome.md) (23), [The reading room](worked-the-reading-room.md) (24), [Agreed twice](worked-agreed-twice.md) (25), [Only where you send it](worked-only-where-you-send-it.md) (26), [The device with no old address](worked-the-device-with-no-old-address.md) (27), [The rule that was refused](worked-the-rule-that-was-refused.md) (29), [The card in another computer](worked-the-card-in-another-computer.md) (31), [The same name, two answers](worked-the-same-name-two-answers.md) (33), [Every ring has a clock](worked-every-ring-has-a-clock.md) (36), [Only your hand](worked-only-your-hand.md) (38), [The side door](worked-the-side-door.md) (18), [The patient one](worked-the-patient-one.md) (39), [The answer that points home](worked-the-answer-that-points-home.md) (40), [The plan comes first](worked-the-plan-comes-first.md) (41), [Where else did it go](worked-where-else-did-it-go.md) (42), [Who was here](worked-who-was-here.md) (43) |
| [`production.md`](production.md) | Pace, camera, the way from the network into the device, Blender, and how a picture stays true and simple |

## How it fits what we have

This folder adds no movement, no colour and no technique. It only arranges what exists.

| Question | Where the answer is |
|---|---|
| What may a movement mean? | [Motion](../10-motion.md): the nine movements, approved |
| How is a way of moving made? | [The motion library](../11-motion-library.md): ten techniques approved, the others tested or proposed |
| What may we say about the product? | [`records/claims/`](../records/claims/), and the table in [Voice](../02-voice.md#what-we-may-say-today) |
| How is a film planned and drawn? | One `film.json`, made by [`film.py`](../../tools/brand/film.py) |
| Which story do we tell next? | **Here** |

## Use it

1. **Pick a scenario** in [the table](scenarios.md#the-pool) by what the audience should discover, not by the effect.
2. **Check its claim again.** Run `python3 -I tools/factory/links.py show CLAIM` and read the record. A claim can change after this page was written.
3. **Find the fact in the code**, at the place the scenario names. If the number there is not the number here, the code is right.
4. **Answer the seven questions** of [Motion](../10-motion.md#start-with-the-idea) in your own words. The scenario gives a start for `conflict`, `takeaway` and `idea`.
5. **Start the project.** `python3 tools/brand/storyboard.py start NAME` makes `brand/films/NAME/film.json` from `worked-NAME.md`, and says what is still to be written by hand. For a scenario without a storyboard, write that page first: [`template.md`](template.md) has the shots, and [this one](worked-the-clock-in-the-dark.md) shows how far to take it.
6. **Run** `python3 tools/brand/library.py repeats NAME`. Two of our films should not look alike.
7. Rough film, then the operator. Then the real one.

## What the brief asked for, and what we draw

The brief of 2026-12-30 describes an older HookProbe in several places. Where it and the product differ, the product wins ([ADR 0096](../../docs/adr/0096-story-first-creative-work-and-motion.md), D5). Each row
names the claim that the picture stands on.

| The brief says | True today | So we draw | Stands on |
|---|---|---|---|
| "eBPF/XDP kernel-level blocking" in the Linux kernel | HookProbe OS has its own kernel, heqk, and no Linux. Its packet rules are in the standard BPF instruction set | Floors of dots that a point falls through, one question on each | `runs-without-linux`, `rules-in-standard-bpf` |
| A "wire-speed shield", about 10 µs, before the processor | The check runs on the processor. All detection tiers took about 0.3 µs for a packet on one core of a Compute Module 5 | The stream that does not slow down on the floors, with the measured number as a note | `inspection-cost` |
| An AI engine that "inspects payload semantics" | Detection is a fixed row of questions and counts. The device decrypts nothing. An AI planner is planned, and it will never enforce | The questions. No brain, no face, no net of nerves | `signed-threat-lists`, `planned-ai-planner` |
| A "zero-day" path traversal or crafted payload | No claim says that the device finds those | An event that it does find: a scan, a flood, a steady rhythm, a lie about an address, and ten more | The scenarios |
| The packet is "dropped/shattered" | Most findings are only observed. A clear case is limited for a time, or blocked | A ring that closes. A point that stops and goes dark. Nothing breaks | `observe-by-default` |
| "Qsecbit / cryptographic microblocks" | QSecBit is one score from recent alerts. Microblocks are not in the product. Alerts lie in a sealed log | The number on the real page, and a row of records that is still there after the dark | `health-score`, `alerts-survive-power-cut` |
| A "collective defense mesh", from one city to another in 30 seconds | Sharing detections between devices is planned | An ending that says "That is our aim", with thin grey rings and nothing that runs between the dots | `planned-several-devices` |
| A legacy product that chokes and overheats | We compare mechanisms, never vendors, and we name no weakness of others | What a look costs on our device, as measured | `inspection-cost` |
| "Voiceover" | A film has no voice. Whose voice it could be is not decided | Words on the screen, so the film works with the sound off | [Motion](../10-motion.md#sound) |
| A zoom from "a world map" into a circuit board | A map claims places and distances that no claim covers | The field of dots, and the dive from one dot into the device on the table | [`macro-dive`](../records/techniques/macro-dive.json) |
| "a Raspberry Pi" | It runs on a Raspberry Pi Compute Module 5 on a carrier board. Other hardware is planned | That board, drawn from its profile, with "Illustration" beside it | `runs-without-linux`, `planned-other-hardware` |

What has no claim at all is listed under [Parked](scenarios.md#parked) with what would bring it back.

## Add a scenario

Copy the nearest one in [`scenarios.md`](scenarios.md). It needs an approved claim, the place in the code, what the audience believes before and after, and a picture that is the method itself.
If you take the words away and the picture says nothing, it is not ready. Then `python3 tools/brand/lint.py`, and a pull request.

A storyboard is asked what a film is asked: `python3 tools/brand/storyboard.py check NAME`. Gate g0 asks all of them, so a claim that changes its status shows here before anybody draws.
