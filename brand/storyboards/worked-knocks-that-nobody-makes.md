<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: Knocks that nobody makes

[Scenario 20](scenarios-2.md#20--knocks-that-nobody-makes) taken through [the five acts](template.md), shot by shot, for 45 seconds. It can be copied into
`brand/films/knocks-that-nobody-makes/film.json`.

**State: a storyboard, proposed on 2026-12-31.** There is no film project, no rough film and no approval. The operator sees the idea first.

**It waits for one yes:** six small lights on a point are a new picture.

It belongs beside [The door gets narrow](worked-the-door-gets-narrow.md). There somebody tries many doors. Here one single knock is enough to be noticed, because of how it is made.

## The idea

| Entry | Answer |
|---|---|
| `subject` | How HookProbe OS notices a packet that no ordinary program would send |
| `meaning` | Somebody who wants to learn about a network does not have to break anything. It is enough to knock in an odd way and to listen to the answer |
| `conflict` | The audience thinks a knock is a knock. A door that is knocked at once has nothing to count |
| `takeaway` | Every connection begins in the same way. The device knows four ways that are wrong, and one such packet is enough to be written down |
| `feeling` | Curiosity, then the small pleasure of spotting the odd one out |
| `idea` | A point carries six small lights. An ordinary beginning lights one of them. The wrong ones can be told apart without a word |
| `arc` | From an evening at a door where every point shows one light, to one point that shows none, to five points side by side, to a ring around four of them |
| `carries` | The six lights. They are seen on every point at the door, then read slowly on five of them, then they are small again in the stream |

## What the pictures stand for

| We see | It means |
|---|---|
| A white point that comes to a door | A packet that belongs to a TCP connection |
| Six small lights in a row on a point | The six signs a packet can carry about the connection it belongs to: urgent, acknowledge, push, reset, begin, end |
| The fifth light alone | "Begin": the first packet of every ordinary connection |
| No light at all | A packet that says nothing about itself. No program sends that to open or close anything |
| The sixth light alone | "End", without the acknowledgement that an ordinary goodbye always carries |
| The first, third and sixth light | Urgent, push and end at once, a mix that belongs to no step of a connection |
| The fifth and sixth light together | Begin and end in the same packet |
| An amber ring around four points | The device has noticed them, and written down who sent them |

## The shots

Forty-five seconds, thirty pictures a second. There is no `device` and no `floors`: the film stays at the door and at the points.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 4 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 4 to 13 | illustration | `router-and-access-point` |
| 3 | `method` | 13 to 31 | architecture | `port-scan-detection`, `os/kernel/kernel/src/rules.rs:TCP_RULES`, `os/kernel/kernel/src/bpf.rs:TCP_NULL_SCAN`, `os/kernel/kernel/src/bpf.rs:TCP_SYNFIN` |
| 4 | `decision` | 31 to 38 | architecture | `port-scan-detection`, `os/kernel/kernel/src/rules.rs:verdict_tcp` |
| 5 | `ending` | 38 to 45 | illustration | `no-account-no-cloud` |

### 1 · `night`, 0 to 4

- **shows:** The field at night, with the lit dot and its ring. Points come to it from the edge of the field.
- **position, camera:** Low and close above the field, on the side of the lit dot that faces the edge. A slow move towards it, which goes on to second 13.
- **sound:** `bed`. `node` at 1.4. `stream`, soft, from 2.0.
- **moves, techniques:** `grid.reveal`, `node.activate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** The camera is close enough to see a door in the ring of the lit dot.

### 2 · `arrival`, 4 to 13

- **shows:** Very close on the door. White points arrive at it, one after the other, and go in. As each comes close, six small lights can be seen on it, in a row. Exactly one of
  them is lit, and on every point it is the same one: the fifth. Then a point arrives with all six dark. It comes at the pace of the others and looks like them from far away.
- **light:** Unchanged. The small lights are white. No point has another colour.
- **particles:** Points with one light arrive at 5.0, 6.2, 7.4, 8.6 and 9.6. The point with no light arrives at 10.6 and stands before the door at 12.4.
- **sound:** `stream`, soft. `step`, soft, for each point with one light. Nothing for the point with none.
- **moves, techniques:** `signal.propagate`; [`signal-journey`](../records/techniques/signal-journey.json).
- **becomes:** The door fades, and the point with no light stays in the picture as a drawing.

### 3 · `method`, 13 to 31

- **shows:** Five points side by side, as large as the picture allows, each with its six lights and a label under it. They appear from left to right. The first is the ordinary
  one: the fifth light. The second has no light. The third has the sixth light alone. The fourth has the first, the third and the sixth. The fifth has the fifth and the sixth
  together. As each of the four wrong ones appears, the ordinary one beside it stays lit, so that the eye can compare.
- **place:** No place. A drawing on the dark ground.
- **position, camera:** Square, at rest.
- **light:** Flat. This is a drawing, and it looks like one.
- **particles:** The points appear at 13.4, 14.2, 18.0, 22.0 and 26.0. The lights of each come on 0.2 seconds after its point.
- **sound:** `step`, soft, at 13.6. Nothing at 14.4. `dull` at 18.2, 22.2 and 26.2.
- **moves, techniques:** `typography.reveal`; notes over the scene.
- **becomes:** A ring begins to close around the four on the right.

### 4 · `decision`, 31 to 38

- **shows:** One amber ring closes around the four wrong points together. The ordinary point stays outside it. A note stands beside the ring: "noticed", and under it the place
  for the sender. Then the drawing gets small and the door is in the picture again. Points with one light arrive and go in, as before.
- **position, camera:** At rest until 34.6. Then it pulls back from the drawing to the door, and from the door to the field.
- **particles:** The ring closes from 31.0 and is closed at 31.6. The note from 31.8. Points with one light arrive at the door at 35.4 and 36.6.
- **sound:** `latch` at 31.6. `node` at 31.8. `step`, soft, at 35.4 and 36.6.
- **moves, techniques:** `detection.confirm`; notes over the scene.
- **becomes:** The field, seen from above.

### 5 · `ending`, 38 to 45

- **shows:** The field from above, with the lit dot and its ring. Points travel to it from the edge. The logo arrives at 42.0.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 41.5. Then it rests.
- **light:** From 42 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 38.6. The `stream` ends at 41.5.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `same` | 4.6 | 7.8 | Every connection begins the same way. | 3.0 s |
| `one` | 8.4 | 11.6 | One light: may I come in? | 3.0 s |
| `none` | 14.4 | 17.6 | This one says nothing at all. | 3.0 s |
| `bye` | 18.2 | 21.4 | This one says goodbye to nobody. | 3.0 s |
| `three` | 22.2 | 25.4 | Three lights that never go together. | 3.0 s |
| `both` | 26.2 | 29.4 | Hello and goodbye in one breath. | 3.0 s |
| `seen` | 31.8 | 34.6 | Nobody knocks like that. Seen. | 2.7 s |
| `local` | 38.6 | 41.6 | No account. No cloud. | 2.3 s |

From 42.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration" from 4 to 38.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| Under the first point | begin |
| Under the second | nothing |
| Under the third | end, alone |
| Under the fourth | urgent, push, end |
| Under the fifth | begin and end |
| The note | noticed |

## Before the rough film

- **Four rules, and no fifth.** Rules 201 to 204 (`rules.rs:TCP_RULES`): no sign at all, "end" alone, "urgent, push, end" and nothing else, and "begin" together with "end".
  The film lights these four mixes and the ordinary beginning. It lights no other mix, because no other one is noticed by these rules.
- **The order of the lights** is the order in the packet: urgent, acknowledge, push, reset, begin, end. The scenario called "begin" and "end" the first and the last. They are the
  last two, and the scenario is corrected.
- **Six lights of eight.** The packet has two more signs, which deal with a full line and not with the connection. The film leaves them out. For three of the rules they must be
  off as well, and a film never has to say so.
- **An ordinary goodbye is not meant.** It carries "acknowledge" beside "end", so it has two lights. Only "end" alone is noticed. The label says "end, alone" for that reason.
- **One is enough to be noticed. It is not enough to be stopped.** A single packet of this kind is written down and passed on (`verdict.rs`, the class of a scan shape). So the
  film shows no point that stops at the door, and the ring closes around a drawing, not around a point in front of the door. A sender that has also tried many doors is the film
  [The door gets narrow](worked-the-door-gets-narrow.md).
- **Why somebody does it** is not in the code. Such packets are known as a way to learn how a machine answers. The film leaves it at "Nobody knocks like that" and names no
  purpose and no sender.
- **No Raspberry.** The four are shown as examples in a drawing, and none of them is the hostile point of a story. They stay white.
- **Sounds.** The scenario asked for a small chord for each point. A chord is not one of the approved sounds. Until the operator decides, the wrong ones get `dull`, and the one
  without a light gets nothing.
- **What is new here:** six small lights on a point, which need a yes. The operator has not seen them yet.
- **Never:** "stops every scan", "no scan goes unseen".
