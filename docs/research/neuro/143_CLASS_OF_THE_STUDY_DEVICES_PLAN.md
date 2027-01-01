<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 143: Which class do the 27 study devices get? (plan, 2027-01-01)

**Status:** plan and program written, **no recording read**. The read runs once, after this plan and the program are on main and the data register has the look.

## 1. Why

Doc 142 showed from the code that the identification's categories and the baseline's list of single-purpose words do not fit each other. It could place only 5 of the 27 smart-home devices that the counter studies (docs 122 to 124) were run on, by their hardware address; none of the five would be judged. For the other 22 the class depends on what each device says about itself, which doc 142 did not read.

Which words should count as single-purpose is an open decision of the operator, in the kernel session. It is easier to make with the answer to one plain question.

## 2. Question

Given what each of the 27 devices says about itself in its recording, **which category does the kernel's own identification give it, and is it judged** by rule 128 and the three bench counters as the lists stand today?

## 3. Data

The 27 UNSW smart-home recordings (`pcaps.zip`, on the archive drive; the extracted files were deleted on 2026-12-25). Read in one pass. Kept per device, outside the repository: its DHCP requests (host name, vendor class, option 55 list, with counts) and up to 400 different mDNS and SSDP frames that it sent, with their total. Nothing else of a frame is kept or looked at: no destinations, no payload of other traffic.

This is a new question to recordings that many studies have used. It tests no rule and has no bar: it reads what the devices announce. The saved requests and frames can answer later questions about identification without a further pass over the recordings; each such use would be entered in the register first.

## 4. Method, fixed now

- **The kernel's own code decides.** `tools/neuro-research/lab/class_devices.py` cuts `devid.rs`, `discovery.rs`, `fpdb.rs` and the function `os_guess` out of the kernel's source at the main of the day, builds them on this computer, and asks `devid::classify`. Single-purpose is the list in `devbase.rs`, read by `class_words.py`.
- **Two answers per device:**
  - **DHCP only:** the device's most frequent DHCP request (discover or request), no announcements. The kernel asks for the class once, at the device's first connection to the internet, which usually comes right after DHCP and before any announcement. This is the likely answer on a box.
  - **With its announcements:** the same request after every kept mDNS and SSDP frame. The best the identification could do.
- **Reported beside it:** devices without any DHCP request in their recording; devices where another of their requests changes the answer; the categories given.
- **Result line:** of 27 devices, how many are judged in each of the two answers. No bar and no outcome words.
- **Not the kernel's, by hand:** the lease's limits (32 bytes of host name and vendor class, 24 of the option 55 list) are applied in the program; the full IEEE maker list is left out, because it gives a maker's name and never a category.

**Prediction:** at most 5 of 27 judged with DHCP only, at most 9 with announcements (60% sure of both).

## 5. What the answer would and would not mean

- Few judged: the three counters and rule 128 would, as the lists stand, be silent for most of the very devices their studies passed on. The list of categories per device then shows which words a widening would have to take in.
- Many judged: the mismatch of doc 142 matters less for devices of this kind than the code suggests.
- Either way it is **27 devices from 2016 to 2019**. Newer devices announce themselves differently, and the tables were written from newer fingerprints. It says nothing about computers, phones or televisions, and nothing about how many devices a real home has of each kind.
- The recordings may start after a device's first DHCP request; a device without one gets its answer from its address prefix and its announcements only, and is named.

## 6. Program

`class_devices.py` (self-test on made-up frames: DHCP discover and request, other message types and other devices left out, an mDNS printer, a pinned address prefix that announcements do not change, a device whose second request changes the answer, and the kernel's own self-test case; it builds the kernel's code each time).

    class_devices.py read <pcaps.zip> <cut.tsv> <out dir>
    class_devices.py count <out dir>
