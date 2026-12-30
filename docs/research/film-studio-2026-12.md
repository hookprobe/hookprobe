<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# The film studio: what we have, what we tested, what we chose (2026-12-29)

Research for [ADR 0096](../adr/0096-story-first-creative-work-and-motion.md). The question was: with what can the brand factory make films, animations and
moving pictures of our screens, at the quality of a studio, without a new service and without a new subscription?

**Answer:** with programs that are already on the computer, and one new command, `tools/brand/film.py`. Nothing was downloaded, no account was opened, no model was used, nothing was
published. "Tested" in this report means that a file came out and somebody looked at it.

## What is on the computer

| Program | Version | Tested | Result |
|---|---|---|---|
| Blender | 5.3.0 | Yes | Draws scenes with depth and light, cuts, encodes H.264 and AAC, reads finished films back for the check. On long runs it sometimes breaks off; the studio starts it again at the missing picture |
| Chromium, the one our browser tests use | build 1254 | Yes | Sets words in our fonts, opens real pages and takes the pictures |
| sharp, a package of Mission Control | 0.35.5 | Yes | Writes GIF |
| FigCraft | 0.21.0 | Yes, see below | Keyframes, MP4 and GIF from the command line |
| FilmCraft | 0.12.0 | No | Installed. Nothing in the first films needed it |
| ArtCraft, LightCraft, SolidCraft | 0.63 | No | Installed. ArtCraft asks for an account and credits, so it waits for the operator |
| ffmpeg | — | — | Not installed, and not needed |

### FigCraft

It was looked at first, as the operator asked. It is a drawing program with a timeline, and it can be driven without a window:

- `motion.keyframe` sets a value at a time, `motion.timeline` sets length and pictures a second, `motion.export` writes MP4 or GIF.
- The test built the grid, the lit dot, its ring and the walking signal in 897 steps. That took 0.7 seconds. The export gave an MP4 with 90 pictures (43 KB) and a GIF with 45 (118 KB).
- The movement is the same as in the film and on the web page. So one description, [`motion.json`](../../brand/motion.json), works in three programs.
- It has no space, no light and no camera. It cannot photograph a real page, and it has no sound.

**Decision:** FigCraft is for sketches, layouts and flat movements. The films are made in the studio.

## Which tool for which job

| Job | Tool we have | Quality it can reach | Automatic | Fits in | Decision |
|---|---|---|---|---|---|
| Graphic design | The brand build, FigCraft | High for our simple language | Yes | Yes | Keep |
| Motion design | Blender and Chromium | High | Yes | `film.py` | Use |
| Flat animation | CSS, FigCraft | High | Yes | A template, a sketch | Use |
| Animation with depth | Blender | High; the ideas set the limit | Yes | `film.py` | Use |
| Film editing | Blender's sequencer | Enough for cuts, fades and captions | Yes | `film_cut.py` | Use. The timeline opens in Blender for a person |
| Compositing | Blender | High | Yes | `film_cut.py` | Use |
| Visual effects | Blender | High | Partly | — | Only when a story needs one |
| Pictures from a model | Public catalogues | High for moods, unsafe for products | Yes | Not connected | Waits for the operator |
| Film from a model | Public catalogues | High for moods, unsafe for products | Yes | Not connected | Waits for the operator |
| Voice | None of ours | — | — | — | None, until it is decided whose voice |
| Sound | Calculated with numpy | Simple and clean | Yes | `film_sound.py` | Use |
| Music | None | — | — | — | None. A licence or a composer is needed |
| Colour | Blender, with our exact values at the end | High | Yes | `film_cut.py` | Use |
| Drawing on many computers | None | — | — | — | Not needed: a film of 25 seconds takes about seven minutes for each format |
| Files for each platform | `motion.json` | Meets the published limits | Yes | `film.py check` | Use |

## Models from outside

The software factory already has one way to a catalogue of models, [`tools/factory/gateway.py`](../../tools/factory/gateway.py): one address on a list, and a key that only the
workflow sees. It is for text. The studio does not use it, and it asks for no key.

The public list of that catalogue was read on 2026-12-29, without a key. It had 807 entries: 79 that make pictures, 37 film, 56 speech, 5 music or sound.

| What it can do | Examples | Price in the list | Seen in the list | Not in the list |
|---|---|---|---|---|
| Film | `google/veo-3.1`, `runway/gen-4.5`, `black-forest-labs/flux-3-1-video` | None shown | Name, inputs, outputs | Price for a second, longest film, right to use the result in advertising |
| Speech | `elevenlabs/eleven-v4`, `google/gemini-3.8-flash-tts` | For each unit of text | The names of the voices, for some | Whose voice it is, and the right to use it |
| Music | `google/lyria-4` | $0.10 for each request | Settings | Who holds the right in the music |

- **None of them was tried**, so nothing here says how good they are.
- **Being in a list is no permission.** The terms of each provider decide, and nobody has read them for us yet.
- **Before the first use** the operator approves the model, the cost and the terms. The project then records the model, the day, the words it was given, the cost and the licence.
- **Never for** a device, a screen, a customer, a person or proof. Nothing confidential is sent.

## Material and rights

| Material | Where from | Right |
|---|---|---|
| Fonts | Space Grotesk, Inter, JetBrains Mono | SIL Open Font License |
| Screens | Mission Control, opened from our own build | Ours |
| Data on the screens | Made up, in the format of the device: [`port-scan.json`](../../brand/films/data/port-scan.json). Its addresses are the ones reserved for examples | Ours |
| The small computer | Built from simple shapes after the makers' public drawings and sizes | Our own model. It shows no maker's logo |
| Sound | Calculated | Ours |
| Stock film, music, photos | None | — |

## Money and computer time

- **Money:** nothing. No paid service is connected, so none can create a bill.
- **Time:** the 25-second film draws about seven minutes for each format on this computer, the 60-second film 10 to 20, so three formats take about 45 minutes. Blender broke off several times on the way. The program noticed it, went on with the next picture, and counted all of them at the end.
- **Care for others:** one job at a time, at low priority. The rough film uses half the size and every second picture.
- **Size:** a finished film is 30 to 90 MB. It does not go into git ([ADR 0091](../adr/0091-brand-brain.md), point 4).

## What the trials found

| Trial | Found | Now |
|---|---|---|
| A film made bad on purpose | The check did not count a small strobing area | It follows the rule of WCAG 2.2, and a test keeps it so |
| Rough film of "Follow the Dot", looked at in every format | Pictures that touched words, small labels on top of each other | Repaired |
| Our measurements, after the operator had asked for motion that feels natural and sound that fits it better | The camera stood still and then rushed: up to 1.8 picture lengths a second, in 16:9. Sounds had times typed by hand, and one came 1.1 seconds too early | The camera moves with weight, at most 1.05 picture lengths a second, and the hard changes of its speed are less than a third of what they were. The picture program writes down what happens when, and what strikes starts there. Rule: [Motion](../../brand/10-motion.md), “Weight” |
| Two critical readers of that change | The new camera went a little past its points, a red point vanished in one picture, the third test lit up twice, and texts said more than the film does | No path goes past its points any more. A test for it runs with the numpy that Blender brings, and is skipped in the gate. The rest is repaired |
| Key pictures in full size | Balls that had gone out stayed as black specks on the board | They get smaller too |
| Three rounds of readers who had not made the film, on the rough film of "Follow the Dot" | Several times "No": a page one could not read, a factory one did not understand, an ending without a point, and words that said more than the product does | The story stayed, the weak passages were made again after each round. Every answer, also each "No", stands in [the project](../../brand/films/follow-the-dot/README.md). It costs minutes on a rough film and an hour on a finished one, so it comes first |
| Rule A1 on our own film | Eight words on screen for three seconds; reading takes four | Four words |
| "Follow the Dot", the first finished films, measured | Two moments flickered more than three times in a second, which no reader had seen: bright things close to the lens, one after the other | Fewer of them, and quieter. Drawn again. Next time the rough film is measured for this before the long drawing |
| A page of our documentation, moved by `film.py screen` | Words broken in the middle of tables, on the page itself | Repaired on the page, not in the picture |

## Where it stands in the factory

- **Brand factory:** projects are in `brand/films/`. Rule A1 of the brand check runs in gate g0 and refuses a film without a complete story, or with a scene that proves nothing.
- **Software factory:** a film is a change like any other: a branch, the gates, a review. There is no new queue and no new service.
- **Mission Control:** nothing is planned in the product. The brand factory is a tool of the maker and has no place on a customer's device ([ADR 0091](../adr/0091-brand-brain.md), D8).
- **Publishing:** there is no connection to any platform. A person posts, after a yes.

## The deliverables of the order

| # | Deliverable | State | Where |
|---|---|---|---|
| 1 | Discovery report | New | This page |
| 2 | FigCraft assessment | New, tested | Above |
| 3 | Comparison of tools | New | Above |
| 4 | Recommended tools | New, in use | [ADR 0096](../adr/0096-story-first-creative-work-and-motion.md), D4 |
| 5 | Report on the models | New, from the public list only. **Nothing tried** | Above |
| 6 | Material and licences | New | Above, and at the end of each project |
| 7 | Motion identity | **Proposed** | [Motion](../../brand/10-motion.md) |
| 8 | Library of movements | New, approved by the operator on 2026-12-30 | [`motion.json`](../../brand/motion.json), [`motion.html`](../../brand/templates/motion.html) |
| 9 | Way of working for creative direction | **Proposed**, and the check for it works | ADR 0096, D1 to D9 |
| 10 | Script and storyboard | New | `film.json`, and the page that is made from it |
| 11 | Animation and drawing | New | `film.py`, `film_scene.py`, `film_journey.py` |
| 12 | Editing | New | `film_cut.py`; the timeline opens in Blender |
| 13 | Settings for the platforms | New | `motion.json`, read on 2026-12-29 |
| 14 | Origin and versions | New | A record beside each film: sources with checksum, programs, settings |
| 15 | Automatic check of a film | New | `film.py check` |
| 16 | Brand factory | New rule, A1 | [Governance](../../brand/05-governance.md) |
| 17 | Mission Control | Decided: nothing in the product | ADR 0091, D8 |
| 18 | Control of costs | New: no paid service is connected | Above |
| 19 | First films | New, **wait for the operator** | [One node](../../brand/films/one-node/README.md), [Follow the Dot](../../brand/films/follow-the-dot/README.md) |
| 20 | Evidence and open work | New | The report of the check, and the next section |

## What comes next

| Step | What | Waits for |
|---|---|---|
| P0 Find out | This report | Done |
| P1 Language of motion | Chapter, numbers, web version, sketch in FigCraft | A yes from the operator |
| P2 Proof | One short film in three formats | A yes from the operator |
| P3 Main film | "Follow the Dot": drawn and measured in three formats, after a yes from the operator to the rough film | A yes from the operator to the finished film |
| P4 Screens | Moving pictures of real pages. Tried with Mission Control and with the documentation | A choice of the pages |
| P5 Material from models | Moods and sound, if wanted at all | Cost, terms, and whose voice |
| P6 Regular work | A film as a normal order in the queue of the factory | P1 to P3 |

**Not done:** no film was posted anywhere or tried on a real phone, and no viewer outside the project has seen one. No person has yet answered the questions of ADR 0096, D9.
