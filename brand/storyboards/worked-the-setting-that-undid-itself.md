<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: The setting that undid itself

[Scenario 22](scenarios-2.md#22--the-setting-that-undid-itself) taken through [the five acts](template.md), shot by shot, for 45 seconds. It can be copied into
`brand/films/the-setting-that-undid-itself/film.json`.

**State: a storyboard, proposed on 2026-12-30.** There is no film project, no rough film and no approval. The operator sees the idea first.

The claim is `signed-settings`, and of its two halves this film shows the second: a change that breaks the connection goes back by itself. The first half, the signature, is
[scenario 38](scenarios-3.md#38--only-your-hand).

It belongs beside [The update that went back](worked-the-update-that-went-back.md): there the software gets one try, here a setting does.

## The idea

| Entry | Answer |
|---|---|
| `subject` | What happens when somebody saves internet settings that do not work |
| `meaning` | Everybody who has set up a router knows the fear: one wrong number, the internet is gone, and the way back is a paper clip in a small hole |
| `conflict` | The owner is not an expert, and the settings of a provider are easy to get wrong. A device that simply obeys keeps the mistake for good |
| `takeaway` | The device only tries a change. It keeps the settings that worked beside the new ones. If the internet does not work within two minutes, the old ones come back, and nobody has to act |
| `feeling` | The small shock of having broken something, a wait that is not helpless, and relief that needed no skill |
| `idea` | The row that leads out of the house. It goes dark, a time runs beside the lit dot, and the row lights up again without a hand |
| `arc` | From a house with a way out, to the real page where one number is changed, to a house without a way out, and back to the house as it was |
| `carries` | The row from the lit dot to the edge. It is lit, then dark, then lit |

## What the pictures stand for

| We see | It means |
|---|---|
| White points on the row from the lit dot to the edge | The internet connection of the house |
| The row goes dark, from the edge inwards | The new settings do not reach the internet |
| A faint dot beside the lit dot | The settings that worked, which the device has kept |
| A time beside the lit dot | How long the device still tries the new settings |
| A point from a dot of the house to the lit dot, and back | Mission Control still opens from inside the house |
| The faint dot moves into the lit dot, and the row lights up | The old settings are in force again |

## The shots

Forty-five seconds, thirty pictures a second. There is no `device`, no `door` and no `floors`: nothing is inspected in this film.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 4 | illustration | `brand/09-channels.md` |
| 2 | `screen` | 4 to 12 | footage | `signed-settings`, `console-on-the-device`, `os/mission-control/src/pages/network/wan.astro` |
| 3 | `arrival` | 12 to 18 | illustration | `router-and-access-point` |
| 4 | `method` | 18 to 30 | architecture | `signed-settings`, `os/kernel/kernel/src/cfgd.rs:TRIAL_AUTO_S`, `os/kernel/kernel/src/cfgd.rs:tick` |
| 5 | `decision` | 30 to 35 | architecture | `signed-settings` |
| 6 | `after` | 35 to 39 | footage | `signed-settings`, `os/mission-control/src/components/ConfigBanners.tsx` |
| 7 | `ending` | 39 to 45 | illustration | `no-account-no-cloud` |

### 1 · `night`, 0 to 4

- **shows:** The field at night, with the lit dot and its ring. White points travel on one row between the lit dot and the edge of the field, out and in.
- **position, camera:** Above the field, so that the row to the edge crosses the whole picture. At rest.
- **particles:** A steady stream on the one row, in both directions.
- **sound:** `bed`, and `stream`, soft. `node` at 1.4.
- **moves, techniques:** `grid.reveal`, `node.activate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** The lit dot is the page that it serves.

### 2 · `screen`, 4 to 12

- **shows:** The page for the internet connection in Mission Control. The pointer goes to one field, one number in it changes, and the pointer presses the button that saves, at 10.0.
- **place:** The real page, photographed by `film.py` with sample data.
- **position, camera:** Square in front of it. From 6.0 a slow push towards the field, which rests at 9.0.
- **sound:** `bed`. `stream` goes on under it. A small tick at 10.0 for the press.
- **moves, techniques:** [`mission-control-reveal`](../records/techniques/mission-control-reveal.json).
- **becomes:** The button is the lit dot in the field.

### 3 · `arrival`, 12 to 18

- **shows:** The field again. The stream on the row gets thin. The dots of the row go dark one after the other, from the edge towards the house, and the last one before the lit dot
  stays dark too. Inside, the white dots of the house are as before.
- **position, camera:** As in shot 1, at rest.
- **particles:** The last point reaches the lit dot at 13.4. The row is dark by 15.5.
- **sound:** `stream` thins out and ends at 15.5. Then `bed` alone.
- **moves, techniques:** [`remembered-state`](../records/techniques/remembered-state.json), which is tested. No approved movement makes a row go dark: see the last section.
- **becomes:** The camera comes down to the lit dot.

### 4 · `method`, 18 to 30

- **shows:** Close on the lit dot. A faint dot stands beside it: the settings that worked. A time stands on the other side, in the code face. It begins at two minutes and counts
  down. At 23.0 a point comes from a dot of the house to the lit dot and goes back. The row to the edge stays dark. Nobody presses anything.
- **position, camera:** Close on the lit dot, at rest.
- **light:** Unchanged. The lit dot is as bright as before: the device is well, and only the way out is gone.
- **particles:** The point from the house at 23.0, back at 24.2. The time runs about ten times as fast as a clock, and a label says so.
- **sound:** `bed`, thin. A slow tick with the time. A `step` at 23.0 and at 24.2.
- **moves, techniques:** `typography.reveal`; [`quiet-noise`](../records/techniques/quiet-noise.json), which is tested.
- **becomes:** The time reaches zero.

### 5 · `decision`, 30 to 35

- **shows:** The time stands at zero and is gone. The faint dot moves into the lit dot. Then the row to the edge lights up again, dot by dot, from the lit dot outwards, and the first
  white point travels along it at 33.0. More follow.
- **position, camera:** Rises from the lit dot until the whole row is in the picture, by 33.5.
- **sound:** `node` at 30.4. `stream` comes back from 33.0.
- **moves, techniques:** `signal.propagate`; [`signal-journey`](../records/techniques/signal-journey.json).
- **becomes:** The lit dot is the page again.

### 6 · `after`, 35 to 39

- **shows:** The same page as before, with a note at its top: the settings were switched back, because the last change did not work. The number in the field is the old one.
- **place:** The real page, photographed by `film.py` with sample data.
- **position, camera:** Square in front of it, at rest on the note.
- **sound:** `bed`, `stream`.
- **moves, techniques:** [`mission-control-reveal`](../records/techniques/mission-control-reveal.json).
- **becomes:** The page is the field, seen from above.

### 7 · `ending`, 39 to 45

- **shows:** The field from above, with the lit dot and its ring, and the lit row to the edge. The logo arrives at 42.0.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 41.5. Then it rests.
- **light:** From 42 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 39.4.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `change` | 4.6 | 8.0 | You change the internet settings. | 2.7 s |
| `wrong` | 8.8 | 11.6 | One wrong number. Saved. | 2.3 s |
| `gone` | 12.8 | 16.0 | The internet is gone. | 2.3 s |
| `tries` | 18.6 | 22.0 | The device only tries the change. | 3.0 s |
| `keeps` | 22.8 | 26.0 | It kept the settings that worked. | 3.0 s |
| `two` | 26.8 | 29.8 | Two minutes. Nobody has to act. | 3.0 s |
| `back` | 30.6 | 34.4 | The old settings are back. By themselves. | 3.3 s |
| `why` | 35.4 | 38.6 | And the page says why. | 2.7 s |
| `local` | 39.4 | 41.8 | No account. No cloud. | 2.3 s |

From 42.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Real screen, sample data" from 4 to 12 and from 35 to 39. "Illustration" from 12 to 35.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| The row to the edge | the internet |
| Beside the faint dot | settings that worked |
| The time | 2:00 |
| Under the time | time runs fast here |

## Before the rough film

- **Two minutes, for a change of the internet settings alone.** The device applies it without a restart and tries it for 120 seconds (`cfgd.rs:TRIAL_AUTO_S`). If the internet works
  in that time, the change is kept at once, and nobody is asked. If it does not, the settings that worked come back (`cfgd.rs:tick`).
- **Five minutes, when the change touches how the owner reaches the device,** such as the Wi-Fi. Then the owner must press a button within 300 seconds, or it goes back
  (`cfgd.rs:WINDOW_S`). That is another film. Do not mix the two numbers.
- **Not every change is undone.** The film shows a change that breaks the connection. A headline must never say that settings always go back.
- **The wrong number** is an address of the provider's side that does not exist. That is the case which was proven on hardware. The page and its fields are shown as they are.
- **If the provider refuses the sign-in,** the device does not wait: it goes back at once (`cfgd.rs:wan_auth_rejected`). The film does not show that.
- **Mission Control stays open from inside the house** during the two minutes. The real page shows the time that is left, and two buttons, "Keep it" and "Roll back now", read on
  2026-12-30. The film may show that page in shot 4 in place of the drawing. Then the time in the picture is the one of the page, and it is not made faster.
- **The words of the note** in shot 6 are the ones on the real page. On 2026-12-30 it says "Settings switched back" and "The last change did not work". Read them again before the
  film is made.
- **No restart.** The old settings come back while the device runs. A restart is only the last way out, when going back itself fails, and the film does not show it.
- **A power cut during the two minutes** ends the try: the device starts with the settings that worked. The film does not show it, and may not claim more.
- **The signature is not in this film.** On a device where the owner has enrolled a key, a change must carry its signature. Photograph the page in one state, and say which.
- **What is new here:** a row that goes dark for a connection that is gone, a faint dot for the settings that were kept, and a time beside the lit dot. They use white only. The
  operator has not seen them yet.
- **Never:** "nobody can ever change your settings".
