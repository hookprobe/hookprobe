<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Worked out: The device with no old address

[Scenario 27](scenarios-2.md#27--the-device-with-no-old-address) taken through [the five acts](template.md), shot by shot, for 30 seconds. It can be copied into
`brand/films/the-device-with-no-old-address/film.json`.

**State: a storyboard, proposed on 2026-12-31.** There is no film project, no rough film and no approval. The operator sees the idea first.

This is a small film, made as a moving picture for a page. It has one dot, one label that will not stay the same, and one ring.

## The idea

| Entry | Answer |
|---|---|
| `subject` | An alert about a device that has only an IPv6 address |
| `meaning` | An alert that names an address is of use only while the address stays with its device. Some newer devices have only the long kind, and they change it by themselves |
| `conflict` | The address in the alert may belong to nothing an hour later. Then the owner knows that something happened, and not where |
| `takeaway` | The alert is tied to the network card of the device. The address may change as often as it likes |
| `feeling` | Something that holds. The relief of a name that stays while the numbers move |
| `idea` | An address is a label beside a dot, and a label can change. A ring closes around the dot, never around the label |
| `arc` | From dots with short labels, to one dot whose long label changes, to a ring around that dot which stays while the label changes again |
| `carries` | The one dot. Its label changes three times, and the dot does not move |

## What the pictures stand for

| We see | It means |
|---|---|
| White dots of the house, each with a short address beside it | Devices with an IPv4 address |
| One dot with a long address beside it, and no short one | A device that uses IPv6 only |
| The long address fades and another one stands in its place | The device has changed its address by itself, as such devices do |
| White points that leave that dot quickly, all to one place | Many connections to one login service, one after the other |
| An amber ring that closes around the dot | The device has noticed it. Nothing is stopped |
| Under the ring: the word "Device" and a hardware address | What the alert names: the network card, which did not change |

## The shots

Thirty seconds, thirty pictures a second. There is no `door`, no `floors` and no `record`.

| # | `id` | Seconds | `kind` | `proof` |
|---|---|---|---|---|
| 1 | `night` | 0 to 3 | illustration | `brand/09-channels.md` |
| 2 | `arrival` | 3 to 10 | illustration | `ipv6-alerts-name-the-device` |
| 3 | `method` | 10 to 18 | architecture | `ipv6-alerts-name-the-device`, `os/kernel/kernel/src/srckey.rs:v6_only`, `os/kernel/kernel/src/srckey.rs:v6_attrib` |
| 4 | `decision` | 18 to 24 | architecture | `ipv6-alerts-name-the-device`, `observe-by-default`, `os/kernel/kernel/src/srckey.rs:v6_only_mac` |
| 5 | `ending` | 24 to 30 | illustration | `no-account-no-cloud` |

### 1 · `night`, 0 to 3

- **shows:** The field at night, with the lit dot and its ring. A few dots near it are a little brighter than the rest.
- **position, camera:** Low above the field, near the lit dot. A slow move towards the brighter dots, which goes on to second 10.
- **sound:** `bed`. `node` at 1.2.
- **moves, techniques:** `grid.reveal`, `node.activate`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** The dots get their labels.

### 2 · `arrival`, 3 to 10

- **shows:** Five dots of the house. Four have a short address beside them. The fifth has a long one, and no short one. While the camera comes closer, the long address fades, and
  another long address stands in its place. The dot has not moved.
- **light:** Unchanged. Dots and labels are white.
- **particles:** The four short labels appear from 3.4 to 4.6, one after the other. The long label appears at 5.4. It changes at 8.6, in 0.4 seconds.
- **sound:** `bed`. `step`, soft, at 8.6.
- **moves, techniques:** `typography.reveal`; [`words-in-space`](../records/techniques/words-in-space.json) (tested, not yet approved).
- **becomes:** The camera rests beside the fifth dot. The other four get dim.

### 3 · `method`, 10 to 18

- **shows:** White points leave the fifth dot, quickly and one after the other, all towards the same place beyond the picture. While they leave, the long address changes once
  more. The points do not care: they keep leaving the same dot. Then an amber ring closes around the dot. It closes around the dot and not around the label. Under the ring a new
  label appears: the word "Device" and a hardware address.
- **place:** The field, close to one dot.
- **position, camera:** Low, beside the dot, at rest. The dot, its label and the place under it are in the picture.
- **light:** Unchanged. The ring is Sunlit Clay. Nothing is Raspberry: the film does not say that this is an attack. It can be a program with an old password.
- **particles:** A point leaves the dot every 0.3 seconds from 10.6 on, and they go on to the end of the film. The address changes at 13.0. The ring closes from 16.4 to 17.0. The
  label under it appears at 17.2.
- **sound:** `bed`. `step`, soft, at 13.0. `latch` at 17.0.
- **moves, techniques:** `signal.propagate`, `detection.confirm`, `typography.reveal`; [`particle`](../records/techniques/particle.json).
- **becomes:** The camera stays. Only the label changes.

### 4 · `decision`, 18 to 24

- **shows:** Seen, and named. Nothing is stopped: the points keep leaving. The long address changes a third time. The ring stays where it is, and the label under it stays what it
  was. Beside the label stand the words "IPv6 only".
- **position, camera:** As before, at rest. From 22.6 it rises, and the dot with its ring becomes one of many in the field.
- **particles:** The address changes at 19.6. "IPv6 only" appears at 20.2.
- **sound:** `bed`. `step`, soft, at 19.6. `node` at 20.2.
- **moves, techniques:** `typography.reveal`; [`living-dot`](../records/techniques/living-dot.json).
- **becomes:** The field, seen from above.

### 5 · `ending`, 24 to 30

- **shows:** The field from above, with the lit dot and its ring. The small ring around the fifth dot is still closed. The logo arrives at 27.0.
- **position, camera:** Pulls back until the approved layout stands in its frame, by 26.5. Then it rests.
- **light:** From 27 on, the exact colours of the palette, without light and shade.
- **sound:** `node` at 24.4.
- **moves, techniques:** `typography.reveal`, `logo.intro`; [`logo-resolution`](../records/techniques/logo-resolution.json).
- **becomes:** The end.

## The words

| `id` | In | Out | Words | It needs |
|---|---|---|---|---|
| `short` | 3.4 | 6.4 | Most devices have a short address. | 3.0 s |
| `long` | 6.8 | 9.8 | Some have only a long one. | 3.0 s |
| `changes` | 10.6 | 13.4 | And that one keeps changing. | 2.7 s |
| `tries` | 13.6 | 17.4 | Again and again, it calls one login service. | 3.7 s |
| `names` | 18.4 | 22.2 | The alert names the device, not the address. | 3.7 s |
| `local` | 24.4 | 26.8 | No account. No cloud. | 2.3 s |

From 27.0: the logo, `hookprobe.com`, and the line "HookProbe OS is in pre-release."

Marks in the corner: "Illustration" from 3 to 24.

Labels in the picture, four words at most each:

| Where | Words |
|---|---|
| Beside the four dots | 192.0.2.11 · 192.0.2.12 · 192.0.2.14 · 192.0.2.19 |
| Beside the fifth dot, one after the other | 2001:db8::7c1e · 2001:db8::b304 · 2001:db8::51a9 · 2001:db8::e6d2 |
| Under the ring | Device 00:00:5e:00:53:2a |
| Beside that label | IPv6 only |

## Before the rough film

- **What the alert names.** For a device that has no IPv4 address, the alert carries the hardware address of its network card (`srckey.rs:v6_only`). Mission Control writes
  "Device" and that address, and "IPv6 only" (`os/mission-control/src/store/sourceName.ts`). It does not write a name that the owner gave. The scenario said "the name of the
  device", and it is corrected.
- **A device with both kinds of address** is named by its short one, also in an alert about its IPv6 traffic (`srckey.rs:v6_attrib`). That is the address the owner knows. This
  film is about a device that has none.
- **The addresses in the picture** are from the ranges reserved for examples: `192.0.2.0/24`, `2001:db8::/32`, and `00:00:5e:00:53:00` to `ff` for a hardware address. The long
  ones are shortened so that they can be read. A real one is much longer.
- **Seen, not stopped.** The alert in the hardware run was rule 124: many connections from one device to one login service. The device counts connections, and it does not see
  whether a password was wrong. The rule only observes (`os/kernel/kernel/src/rules.rs:RULE_BRUTE`). So the ring closes, the points go on, and no point gets small and dark.
- **For as long as the device runs.** The device keeps the network cards of such devices in memory, sixty-four of them (`srckey.rs:v6_only_mac`). After a restart an alert from
  before it shows "IPv6-only device" and a number in place of the hardware address. With more than sixty-four such devices the oldest is forgotten earlier. The kernel side
  confirmed this on 2026-12-31. No word of the film says "always" or "for good".
- **A phone can change its hardware address too.** Then it is a new device to the alert. The film shows a device that keeps its network card, and it never says that a device is
  known whatever it does.
- **What was proven on hardware.** One run: a device with a global IPv6 address and no IPv4 address, on the Wi-Fi of the device, and an alert of rule 124 that carried its hardware
  address.
- **The sound.** The scenario asked for a soft tick when the label changes. That is not an approved sound, so the storyboard uses `step`, soft.
- **What is new here:** a label that fades and gives way to another, three times. It is close to the number that gives way to a name in
  [Every dot gets a name](worked-every-dot-gets-a-name.md), which is still proposed. The operator has seen neither in a picture.
- **Never:** "identifies the person".
