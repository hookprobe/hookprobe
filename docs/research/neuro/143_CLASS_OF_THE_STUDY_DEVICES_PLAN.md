<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 143: Which class do the 27 study devices get? (plan, 2027-01-01)

**Status:** plan and program written, amended once before any read after the data session's review (section 7). **No recording read.** The read runs once, after this plan and the program are on main and the data register has the look.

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
- Either way it is **27 devices from 2016 to 2019**. Newer devices announce themselves differently, and the tables were written from newer fingerprints. It says nothing about computers, phones or televisions, and nothing about how many devices a real home has of each kind.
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
