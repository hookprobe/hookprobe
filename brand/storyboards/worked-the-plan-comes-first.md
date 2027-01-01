<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: The plan comes first

[Scenario 41](scenarios-3.md#41--the-plan-comes-first) taken through [the five acts](template.md), shot by shot, for 45 seconds. It can be copied into
`brand/films/the-plan-comes-first/film.json`.

**State: a storyboard, proposed on 2027-01-01.** There is no film project, no rough film and no approval. The operator sees the idea first.

**Status to show in the film:** "Works in QEMU. Not yet run on hardware." The claim is `rule-shown-as-plan`. What the rule of the film does to the phone stands on
`device-access-rules`, which is tested in QEMU as well.

This film has no attack and no event. A person wants to change one thing, and the film shows what happens between wanting it and having it.

## The idea

| Entry | Answer |
|---|---|
| `subject` | The plan that Mission Control shows before a permanent rule is made |
| `meaning` | In most routers a setting is changed with one click. What it does shows afterwards, when something at home has stopped working |
| `conflict` | To make a rule, one has to be sure of it. To be sure, one would have to try it |
| `takeaway` | A permanent rule that you make in Mission Control is asked of the device first. The device answers what would change, and writes nothing. It becomes a rule only when you approve it |
| `feeling` | The calm of reading one line before signing it |
| `idea` | A note at the lit dot, with "now" and "then". While the note is open, the points of the phone go where they always went |
| `arc` | From a phone whose points go everywhere, to a note that says what would change while nothing changes, to the real plan with its two buttons, to the first point that is not passed on |
| `carries` | The points that the phone sends to the printer. Three are passed on. The fourth is not |

## What the pictures stand for

| We see | It means |
|---|---|
| White points that leave the phone, pass the lit dot and go on to the edge and to the printer | The phone has full access: the internet, and the other devices of the house |
| A note that opens at the lit dot, with two lines: "now" and "then" | The device itself has answered what the rule would change. It has written nothing |
| Points of the phone that still reach the printer while the note is open | A plan is not a rule. Nothing is different yet |
| The real page, with one line and two buttons | The same plan in Mission Control. A person reads it and decides |
| The note with one line left, and a point that reaches the lit dot, gets small and dark, and is gone | The rule is in force. The device does not pass this point on, and nothing is wrong |

## The shots

Forty-five seconds, thirty pictures a second. There is no `door`, no `floors`, no ring and no `record`.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 4 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 4 to 11 | illustration | `router-and-access-point` |
| 3 | `method` | 11 to 24 | architecture | `rule-shown-as-plan`, `os/kernel/kernel/src/ownerapi.rs:submit` |
| 4 | `screen` | 24 to 32 | footage | `rule-shown-as-plan`, `console-on-the-device`, `os/mission-control/src/components/OwnerChangePlan.tsx`, `os/mission-control/src/components/PlanDiff.tsx` |
| 5 | `decision` | 32 to 38 | architecture | `rule-shown-as-plan`, `device-access-rules`, `os/kernel/kernel/src/devpolicy.rs:allows` |
| 6 | `ending` | 38 to 45 | illustration | `no-account-no-cloud` |

### 1 · `night`, 0 to 4

- **shows:** The field at night, with the lit dot and its ring. Two dots near it are a little brighter than the rest.
- **position, camera:** Above the field, at an angle. A slow move towards the two dots, which goes on to second 11.
- **sound:** `bed`. `node` at 1.4.
- **moves, techniques:** `grid.reveal`, `node.activate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** The two dots get their names.

### 2 · `arrival`, 4 to 11

- **shows:** Two dots of the house, each with a name under it: "guest's phone" and "printer". White points leave the phone. They pass the lit dot and go on: some to the edge of
  the field, some to the printer. Nothing holds any of them.
- **light:** Unchanged. Every point is white.
- **particles:** To the edge at 5.0, 6.6, 8.2 and 9.8. To the printer at 5.8, 7.4, 9.0 and 10.4. Each arrives 0.8 seconds after it left.
- **sound:** `stream`. `step`, soft, for each point that arrives.
- **moves, techniques:** `typography.reveal`, `signal.propagate`; [`signal-journey`](../records/techniques/signal-journey.json).
- **becomes:** The camera rises until the phone, the lit dot, the printer and the edge are seen as a plan.

### 3 · `method`, 11 to 24

- **shows:** A note opens at the lit dot. Its heading is "would change", and it has two lines: "now · Full access" and "then · Internet only". The note stays open to the end of
  the shot. Under it the phone goes on as before: its points pass the lit dot and reach the edge, and they reach the printer. None stops.
- **place:** The field, seen as a plan. No dot leaves its place.
- **position, camera:** Square above the field, at rest.
- **light:** Flat. This is a drawing, and it looks like one. The lit dot is Sunlit Clay, as always. Nothing else has a colour.
- **particles:** The note opens from 12.2 to 12.8. To the edge at 13.0, 17.0 and 21.0. To the printer at 15.0, 19.0 and 23.0. Each arrives 0.8 seconds after it left.
- **sound:** `stream`, soft. A small `node` when the note is open. `step`, soft, for each point that arrives.
- **moves, techniques:** `typography.reveal`, `signal.propagate`; [`particle`](../records/techniques/particle.json), with notes over the scene.
- **becomes:** The two lines of the note become the line of the page.

### 4 · `screen`, 24 to 32

- **shows:** Mission Control, on the page that lists the devices of the house, with the phone open. Under "Move guest's phone" stands the plan: one line with the kind of rule,
  the device, and what it has now and would have then. Below it are the two buttons, "Approve plan" and "Reject". Nobody presses anything.
- **place:** The real page, photographed by `film.py` with sample data.
- **position, camera:** Square in front of it. A slow push towards the line of the plan, which rests at 27.6.
- **sound:** `bed`.
- **moves, techniques:** [`mission-control-reveal`](../records/techniques/mission-control-reveal.json).
- **becomes:** The line of the plan becomes the note at the lit dot.

### 5 · `decision`, 32 to 38

- **shows:** A person decided. The field as a plan again. The note at the lit dot has one line now: "Internet only". A point leaves the phone for the edge, passes the lit dot and
  arrives. The next one is meant for the printer. It reaches the lit dot, gets small and dark, and is gone.
- **position, camera:** Square above the field, at rest. From 36.4 it rises.
- **particles:** The note has one line from 32.4. To the edge at 33.0, there at 33.8. For the printer at 34.6: at the lit dot at 35.2, gone at 35.8.
- **sound:** `node` at 32.4. `step` at 33.8. `knock`, soft, at 35.2.
- **moves, techniques:** `signal.propagate`; [`particle`](../records/techniques/particle.json), with notes over the scene.
- **becomes:** The field, seen from above.

### 6 · `ending`, 38 to 45

- **shows:** The field from above, with the lit dot and its ring. The two dots are calm. The logo arrives at 42.0.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 41.5. Then it rests.
- **light:** From 42 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 38.6. The `stream` ends at 41.5.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `want` | 4.6 | 8.3 | You want the guest's phone on Internet only. | 3.7 s |
| `now` | 8.6 | 11.0 | Today it reaches everything. | 2.3 s |
| `ask` | 11.8 | 15.2 | First the device says what would change. | 3.3 s |
| `still` | 16.0 | 19.0 | Nothing is written. Nothing has changed. | 3.0 s |
| `read` | 20.0 | 23.7 | You read it before it is a rule. | 3.7 s |
| `yes` | 24.6 | 28.0 | Only your approval makes it a rule. | 3.3 s |
| `why` | 28.2 | 31.9 | It asks for a reason and a password. | 3.7 s |
| `rule` | 32.6 | 36.3 | Approved. Now the printer is out of reach. | 3.7 s |
| `local` | 38.6 | 41.6 | No account. No cloud. | 2.3 s |

From 42.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration" from 4 to 24 and from 32 to 38. "Sample data" from 24 to 32. "Works in QEMU. Not yet run on hardware." from 11 to 38.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| Under the two dots | guest's phone · printer |
| The heading of the note | would change |
| The two lines of the note | now · Full access, then · Internet only |
| Beside the point that is gone | not passed on |

## Before the rough film

- **Which rules have a plan.** The ones that a person makes to last, in Mission Control: the kind of access of a device, its Shield profile, a name that is always allowed or
  always blocked, the name of a device, and what happens to new devices (`ownerRules.ts`). The film shows the first of these. It says "a rule", and never "every change".
- **What has no plan.** An action for a time, such as holding or isolating a device, asks before it acts and shows no plan. An update and a restart have none. A signed file
  has none. The claim's record forbids all three, and the headlines keep to "a rule".
- **The device writes the plan, not the page.** The page sends the rule with the word that nothing is to be written. The device works out what is so now, what would be so then,
  and whether something else would win over the rule, and it answers that (`ownerapi.rs:submit`). So the note opens at the lit dot. The reason and the password are asked for
  only when the rule is really made.
- **A plan can say that the rule would change nothing:** for a device that a signed file fixes, and for a name that Shield decides before it reads the owner's rules. The page
  then gives the reason in plain words. The film does not show such a plan, and no word says that every rule takes effect.
- **A plan can warn.** Since 2027-01-01 it warns the person who is about to take Mission Control away from the device in their own hand. The phone of this film is a guest's, and
  the person sits at another device, so the plan of the film has no warning. On a device without lasting storage the plan says that the rule lasts until the next restart.
- **Approving asks twice over.** After "Approve plan" the page asks "Make this a permanent rule?", for a reason, which is kept in the journal, and for the device password. The
  film names both in one headline and does not show the sheet. A film that shows it must never show a password being typed.
- **"Applied and verified" comes last.** The page writes it only after it has read the rule back from the device and the device says that it is in effect. Without lasting
  storage it says "In effect now" and that the change is lost at the next restart. The film shows the point that is not passed on, and does not quote either sentence.
- **Rejecting changes nothing,** and leaving the page does not either. The film shows the other way. A cut of the film that ends at 32 is true as well.
- **"Internet only" has no way to Mission Control** and none to the other devices of the house (`devpolicy.rs:allows`). The phone keeps the internet, so its point to the edge
  arrives in the last shot. For a house with another router in front of HookProbe, see the note in [Four kinds of welcome](worked-four-kinds-of-welcome.md): it is not shown.
- **What does not pass the device is not ruled by it.** The phone and the printer of this film are on its Wi-Fi.
- **What was proven.** In QEMU. On hardware the plan has not been run yet, and the mark in the corner says so.
- **The page** is photographed with made-up devices, and "Sample data" stands in the corner. On 2027-01-01 the line of the plan is built as kind, device, and the two states in
  the device's own words; read the page for the exact line and for its route before the rough film, and write the labels of the note the same way. If the two buttons are grey
  with sample data, the film shows them grey.
- **What is new here:** nothing. The dots, the points, the point that is not passed on and a note over the scene are all in the lexicon.
- **Never:** "every change is shown as a plan", "nothing changes without your approval", "a plan before an update, a restart or a hold", "a plan for a signed file", "protects
  devices that cannot protect themselves".
