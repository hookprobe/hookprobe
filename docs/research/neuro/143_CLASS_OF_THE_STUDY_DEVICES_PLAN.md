<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 143: Which class do the 27 study devices get? (plan, 2027-01-01)

**Status:** read and counted once on 2027-01-01 (section 8). Of the 27 devices none starts as single-purpose at the moment the kernel asks, and one does after everything it said. Sections 1 to 7 are the plan as it stood before the read.

## 1. Why

Doc 142 showed from the code that the identification's categories and the baseline's list of single-purpose words do not fit each other. It could place only 5 of the 27 smart-home devices that the counter studies (docs 122 to 124) were run on, by their hardware address; none of the five would be judged. For the other 22 the class depends on what each device says about itself, which doc 142 did not read.

Which words should count as single-purpose is an open decision of the operator, in the kernel session. It is easier to make with the answer to one plain question.

## 2. Question

Given what each of the 27 devices says about itself in its recording, **which category does the kernel's own identification give it, and is it judged** by rule 128 and the three bench counters as the lists stand today?

## 3. Data

The 27 UNSW smart-home recordings (`pcaps.zip`, 13.9 GB, on the archive drive; the extracted files were deleted on 2026-12-25). The archive is the only copy, so it is **copied once to this computer, the copy is compared with the recorded checksum, and the read runs from the copy**. A fault in the program then costs no second read of the drive, and the data session can recount from the same copy. The copy is removed after both counts.

Read in one pass. Kept per device, outside the repository:

- its DHCP discovers and requests, in the order of time, as runs of equal frames with first time, last time and count;
- up to 400 different mDNS and SSDP frames that it sent, **only those the kernel uses**: mDNS answers, and SSDP frames that begin `NOTIFY` or `HTTP/1.1 200`. "Different" is judged by the UDP payload, so a repeat with another IP header number is not different. Questions are counted and not kept;
- two times: the first frame that makes the kernel ask for the class (section 4), and the first connection to a public address; and counts: frames sent, frames with a VLAN tag (the tag is stepped over), frames that are neither IPv4, IPv6 nor ARP, UDP frames cut short.

Nothing else of a frame is kept or looked at: no destinations, no payload of other traffic. The table holds host names, serial numbers and device identifiers of the laboratory's devices. Only counts and categories leave it; it is not used for training; each later use is entered in the register first.

This is a new question to recordings that many studies have used. It tests no rule and has no bar: it reads what the devices announce.

## 4. Method, fixed now

- **The kernel's own code decides.** `tools/neuro-research/lab/class_devices.py` cuts `devid.rs`, `discovery.rs`, `fpdb.rs`, the function `os_guess` and the DHCP identity parser (`client_identity` and `clean` of `hal/src/dhcpwire.rs`) out of the kernel's source at the main of the day, builds them on this computer, and asks `devid::classify`. Single-purpose is the list in `devbase.rs`, read by `class_words.py`.
- **The lease as the access point builds it:** at each REQUEST, every field that is not empty (host name, vendor class, option 55 list) replaces the old one; a DISCOVER is not kept. The kernel's parser cleans and shortens the fields itself.
- **Four answers per device.** The first is the nearest to a real box:
  - **At the moment the kernel asks:** the REQUESTs and the kept announcements up to the first frame that makes the kernel ask for the class. In the kernel that is the first TCP SYN or UDP frame over IPv4 from the device's leased address to an address that is not in 10/8, 127/8, 172.16/12 or 192.168/16. A broadcast to 255.255.255.255, a link-local address or a multicast group count as well; only frames to the six discovery group addresses (mDNS, SSDP, LLMNR) are taken out before. So the kernel often asks earlier than at the first connection to the internet. Announcements made before that moment count, because the kernel reads them first. If no REQUEST stands before that moment, the line says so: it is then the recording's beginning, not the device's first day at home.
  - **DHCP only:** the lease from the REQUESTs before the device's first connection to a public address, no announcements. The kernel asks for the class once, at that first connection. If the recording holds no REQUEST before it (the recording began later), the first REQUEST in the recording is used, and the line says which of the two it was.
  - **After everything it said:** all REQUESTs and all kept announcement frames, in the order of time. This is not the best case: more announcements can take a category away (a speaker that also announces a workstation service becomes a computer).
  - **At any moment:** whether the answer was single-purpose after any one of these frames.
- **"Judged" means: starts as single-purpose.** The baseline turns a device that uses more than 16 services while learning into a general one; that is not modelled. A device called `tv` or `media` is printed apart: rule 128 and the missing-names counter judge it, the new-place and many-places counters leave it out.
- **Printed for every device:** the counts of section 3; whether the announcement limit was reached; and "nothing seen" for a device without any DHCP frame or announcement, so that it cannot pass for a device without a category.
- **Result line:** of 27 devices, how many start as single-purpose in each of the four answers, how many had no REQUEST before the moment the kernel asks, how many of those are televisions, and how many reached the limit. No bar and no outcome words.
- **Not the kernel's:** the full IEEE maker list is left out, because it gives a maker's name and never a category. A REQUEST that the kernel would refuse (for an address that is not the device's) counts like an accepted one. "First connection to a public address" is taken as the first TCP SYN or UDP frame to an address that is not private, link-local or multicast. "From the device's leased address" is taken as: from a private address. The count prints the kernel commit the code was cut from.

**Prediction** (made before the amendments of section 7, for "DHCP only" and "after everything"; none was made for the other two): at most 5 of 27 with DHCP only, at most 9 after everything (60% sure of both).

## 5. What the answer would and would not mean

- Few judged: the three counters and rule 128 would, as the lists stand, be silent for most of the very devices their studies passed on. The list of categories per device then shows which words a widening would have to take in.
- Many judged: the mismatch of doc 142 matters less for devices of this kind than the code suggests.
- Either way it is **27 devices recorded from September 2016 to April 2017**. Newer devices announce themselves differently, and the tables were written from newer fingerprints. It says nothing about computers, phones or televisions, and nothing about how many devices a real home has of each kind.
- The recordings may start after a device's first DHCP request; a device without one gets its answer from its address prefix and its announcements only, and is named.

## 6. Program

`class_devices.py` (self-test on made-up frames, building the kernel's code each time: the kernel's own self-test case; a DISCOVER that is not kept; a later request without a host name; odd bytes in a host name; a frame with a VLAN tag; 500 questions and 500 repeats before a printer's announcement; the limit; a pinned address prefix that announcements do not change; a speaker that becomes a computer; requests before and after the first connection; a broadcast that makes the kernel ask before the first public connection, with an announcement before it).

    class_devices.py read <copy of pcaps.zip> <cut.tsv> <out dir>
    class_devices.py count <out dir>

## 7. Amended before any read (2027-01-01)

The data session read the plan and the program, built it, and tried made-up frames. Four faults, all in above; no recording had been opened.

1. **The 400 places would have filled with the wrong frames.** Repeats counted as different because the IP header's number was in the hash, and questions were kept although the kernel ignores them: 500 questions before one printer announcement gave "no category". Now only frames the kernel uses are kept, and they are compared by their UDP payload.
2. **The lease was not the kernel's.** The first version took the most frequent request and cut the fields by hand. Now the requests are kept in the order of time, the kernel's own parser reads them, and the lease is built field by field as the access point does.
3. **"The best the identification could do" was wrong,** because more announcements can take a category away. The answer is now called "after everything it said", and "at any moment" stands beside it.
4. **Frames with a VLAN tag were dropped without a word.** The tag is stepped over, and the frames not understood are counted per device.

Named: what "judged" leaves out (the 16 services, televisions), in section 4. The read from a copy and not from the drive, in section 3, is the data session's proposal too.

**Second amendment, the same day, still before any read.** The data session accepted the above with one addition, because it is a field of the saved table: the moment at which the kernel asks is earlier than the first connection to a public address. The table now keeps both times, and the answer at the kernel's own moment leads the result line. The data session also corrected its own note: the access point keeps the identity only at a REQUEST, which is what the program does. It replayed 150 made-up devices frame by frame against the saved table: no answer differed.

## 8. The read and the count (2027-01-01)

One read and one count, after plan, program and the register's entry were on main (hookprobe/hookprobe#3519) and compared equal on a fresh fetch. The archive was copied once from the drive; the copy's SHA-256 was equal to the recorded one (`feb647d4…0e68`). Program sha256 `5ffe2f68e4b0…`, unchanged. Kernel source: commit `adaf4b83f`. All 27 recordings were read, in 2 minutes 23 seconds.

**Result line, as printed:**

> of 27 devices, start as single-purpose at the moment the kernel asks: 0 (without a request before that moment: 14); with the DHCP requests alone: 0; after everything they said: 1 (televisions among them: 0); at any moment: 1; announcement limit reached: 0

| Answer | Single-purpose, of 27 |
|---|---|
| At the moment the kernel asks | 0 |
| DHCP requests alone | 0 |
| After everything the device said | 1 (the printer, by its announced services) |
| At any moment | 1 |

Categories after everything: none 13, `voice_assistant` 6, `health` 3, `bridge` 1, `network` 1, `gaming` 1, `smart_home` 1, `printer` 1.

| Category | Devices |
|---|---|
| none | door bells (2), air quality sensor, motion sensor, switch, blood pressure meter, one camera, toy, light bulb, smoke alarm, weather station, indoor camera, smart-home hub |
| `voice_assistant` | smart speaker with an assistant, four cameras, photo frame |
| `health` | baby monitor, sleep sensor, scale |
| `bridge`, `network`, `smart_home` | light bridge, smart plug, smart-home plug (by its announcements) |
| `gaming` | a speaker |
| `printer` | the printer |

No device was "nothing seen", none reached the limit of kept frames (the most kept: 332), and at most 8 frames of a device carried a VLAN tag.

**What it says**

- **As the lists stand, rule 128 and the three bench counters would judge none of these 27 devices** at the moment the kernel decides; the counters' studies (docs 122 to 124) passed on them. The one device that becomes single-purpose later, the printer, does so by announcements that come after that moment; the kernel asks once and keeps the answer.
- Two causes add up. The first is doc 142's: the words do not fit (`health`, `bridge`, `network`, `smart_home`, `voice_assistant` are not on the list). The second is new here: **thirteen devices get no category at all, and six get a wrong one** (four cameras and a photo frame as `voice_assistant`, a speaker as `gaming`).
- **Where the wrong ones come from** (the data session looked this up in the saved table at its recount; the two entries are checked in the source): nine devices send the same DHCP option 55 list, `1,3,6,12,15,28,42`, and all nine name a common small DHCP program in their vendor class. It is that program's list, not a product's. The table calls it a "Google Nest Mini", `voice_assistant`, confidence 96 (`fpdb.rs`). Six of the nine get that answer; it is right for one, and there only in the category. The other three are kept from it by their address prefix. The speaker sends `1,28,2,3,15,6,12`, which the table calls a "Steam Deck", `gaming`, 92.

**Limits**

- For 14 of the 27 the recording holds no DHCP request before the kernel's moment: the recording began after the device had joined. For them the first row is the recording's beginning, not the device's first day. The second row (their first request in the recording) and the third do not depend on that, and give 0 and 1.
- **The recount is equal, and only half independent.** The data session read the recordings with its own program (they are pcapng) and got the same four answers, the same "request before the moment", and the same frame and announcement counts for all 27 devices. The class came from the kernel's own code in both counts, so that part was not checked a second way; the kernel's files were the same at both commits.
- 27 devices of one laboratory, recorded from 2016-09-22 to 2017-04-13 (203 days). The fingerprint tables were written from newer devices. Nothing here speaks for computers, phones or televisions, and no rule was tested.
- Not modelled: the 16 services that turn a device general; a REQUEST the kernel would refuse. A late renewal sent as a broadcast counts as "the kernel asks" here and not in the kernel; the data session's count leaves such frames out and the answers are equal, so no device turns on it.

**Prediction:** at most 5 and at most 9 (for the second and third answer). Both held, from far below.

## 9. What follows, as proposals

Nothing is changed in the kernel by this document. Two proposals, each needing its own decision:

1. **A DHCP option list that a generic DHCP program sends should not name a product.** The two entries above would have to go, or yield when the vendor class names such a program. Which other entries are of that kind can be looked up in the saved table after an entry in the register; that is a question of the table's upkeep, and the kernel session's to decide.
2. **What an unknown device counts as.** Today it is general, so nothing opens the single-purpose rules for it. Judging devices without a category would open them for 19 of these 27 at the moment the kernel asks, for 15 with the DHCP requests alone and for 13 after everything they said, and for every computer and phone the identification does not recognise, where the rules were never tested. That is a rule question and needs its own plan, and a rule drawn from these 27 devices needs a test on other devices.

Together with docs 140 and 142: the counters work in the kernel's packet path, and they are silent in a home because no class opens them.
