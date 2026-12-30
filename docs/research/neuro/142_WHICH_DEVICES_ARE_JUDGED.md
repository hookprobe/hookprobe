<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 142: Which devices do the single-purpose rules judge? (2026-12-30)

**Status:** a reading of the kernel's source at main `54e4b36bc`. No recording and no table was read, nothing was run on a device, and nothing in the kernel is changed by this document.

## 1. Why

Doc 140 found that the three bench counters (upload to a new place, names that do not exist, many places) judge only a device that the baseline calls single-purpose, and that nobody had measured how many of a home's devices get that class. The same class decides rule 128 (a single-purpose device uses a new port). This document answers the first half of the question from the code: **which categories can the identification give, and which of them count as single-purpose?**

## 2. How a device gets its class

At a device's first outbound connection the baseline (`devbase.rs`) asks the identification (`devid.rs`) once for its category, and keeps the answer: single-purpose or general. The category comes from the first of these that matches: the DHCP vendor class (phones and Windows computers), a hardware address prefix that names a product, an exact DHCP option 55 list, the DHCP host name. Services the device announces (mDNS, SSDP) give the category only when the matching entry has none. A device that matches nothing has no category and is general.

Single-purpose is a fixed list of nine words: **camera, doorbell, iot, media, plug, printer, speaker, thermostat, tv**.

## 3. What the tables give

Counted with `tools/neuro-research/lab/class_words.py`, which reads the four source files:

| Source of the category | Entries | Give a single-purpose word |
|---|---|---|
| DHCP option 55 (confidence 75 or more) | 78 | 11 |
| Hardware address prefix that names a product | 75 | 10 |
| DHCP host name | 28 | 10 |
| Announced services | 7 | 3 |

- **Four of the nine words are given by no table: doorbell, media, plug, thermostat.** No device can get them.
- **The tables use other words for the same things.** A television is `smart_tv` in 12 entries and `tv` only by host name or announced services. A streaming box is `streaming` (7 entries), never `media`. A smart speaker is `voice_assistant` in 28 entries; `speaker` comes only from announced services, and only if the matching entry has no category of its own.
- **Categories that are given and are not single-purpose:** bridge, health, smart_home, smart_hub, smart_tv, streaming, voice_assistant, wearable, voip, network, and the computers, phones, tablets and game consoles, which are rightly general.

So among the smart-home devices the tables know, these are **not judged** by rule 128 or by the three counters: smart speakers with an assistant, televisions and streaming boxes known by address prefix or option 55, light bridges and smart-home hubs, health devices, and everything matched as "network" by its maker's prefix. **Judged** are printers, cameras, devices called `iot`, and televisions recognised by their host name or their announcements.

## 4. The 27 devices of the studies

The studies behind the three counters (docs 122 to 124) passed on 27 smart-home devices of the UNSW recordings. By hardware address alone, which is in the recordings' file names:

- 5 of the 27 have a prefix that names a product, and **none of the five would be judged**: the light bridge is `bridge`, the smart plug is `network` by its maker's prefix, and the baby monitor, the sleep sensor and the scale are `health`.
- The other 22 have no such prefix. Their class depends on their DHCP request and their announcements, which this reading did not look at. How many of them would be judged is **not known**.

One of the five is the baby monitor, one of the two devices that broke the bar per device in doc 141. So the counters were studied on devices that, as the tables stand, they would partly not judge. For the camera of doc 141 and for the printer and the door bell of doc 122's alerts the class is among the 22 not known.

## 5. What this does and does not show

- **Shown, from the code:** the list of single-purpose words and the words in the identification's tables do not fit each other. It is not a question of data.
- **Not shown:** how many devices of a real home get which class. That needs the DHCP requests of real devices; the bench line "frames of other devices (not judged)" of the new-place counter shows it on a box.
- **Not a proposal to judge everything.** Which categories should count as single-purpose is a judgement. A smart speaker with an assistant talks to many places and plays what its owner asks; the studies included one and passed, but doc 124 left televisions out of two rules on purpose. Rule 128 would judge more devices after any widening, and its false alarms on them are not counted anywhere.
- A television marked `smart_tv` is not marked as a television for the two counters that leave televisions out (they look for `tv` and `media`). Today that has no effect, because such a device is not judged at all; it would matter the day `smart_tv` became single-purpose.

## 6. For the kernel session, as information

Nothing is asked for. If the lists are brought together, three things would need a decision there, with the operator's yes in that session: which of the tables' words count as single-purpose; whether `smart_tv` and `streaming` are also the televisions that two counters leave out; and a check of rule 128 on the newly judged kinds. `class_words.py` prints the lists for any kernel source, so a change can be read off at once.
