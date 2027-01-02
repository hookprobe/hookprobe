<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# 145: A positive sign for single-purpose devices (notes without data, 2027-01-02)

**Status:** notes from the kernel's source and from published sources. No recording, no table and no downloaded file was read. Nothing here is a proposal to change the kernel; it says what would have to be measured first, and what was looked at and rejected.

## 1. Where docs 142 to 144 leave us

Rule 128 and the three bench counters judge only devices whose category is on the single-purpose list. Of the 27 study devices none gets such a category when the kernel asks (doc 143), and after the kernel's correction none gets a name from the option 55 table at all (doc 144). So in a home these detections would be silent for devices like them.

Two ways to open them were on the table:

- **A missing sign:** a device without a category counts as single-purpose.
- **A positive sign:** a device counts as single-purpose when it says so itself. The one such sign the kernel already reads is a DHCP vendor class that begins with `udhcp`; its OS guess then says "embedded Linux". 12 of the 27 study devices send it (doc 144: 9 + 2 + 1).

## 2. What the kernel's code does with computers and phones today

Fifteen made-up devices were run through the kernel's own identification (main `e7a6f6ead`), all with a private address so that no maker's prefix helps:

| Device | Category |
|---|---|
| Windows with its `MSFT` vendor class | desktop, whatever the host name |
| Android with its `android-dhcp` vendor class | phone, also without a host name |
| iPhone named "iPhone", or with an option list the table has | phone |
| Mac named "MacBook-Pro" | laptop |
| iPhone without host name, list not in the table | none |
| Mac named "Mac-mini" or after a person, list not in the table | none |
| Linux laptop or Chromebook (with or without a `dhcpcd` vendor class) | none, unless its list is one of a few table entries: "RHEL/CentOS/Fedora", "Ubuntu Desktop", "Raspberry Pi OS" (category `sbc`), "Chromebook (Legacy)" |
| Windows or Android without the vendor class and without a telling host name | none |

So the missing sign would take in Linux computers, Chromebooks and some Apple devices. The host name rules also look for a word anywhere in the name, so a computer named after "nest" or "echo" gets a smart-home category today.

## 3. A net that already exists, and how wide its holes are

`devbase.rs` learns a device's services, as (protocol, destination port), for 24 hours. The 17th different service in that time **turns the device general**, whatever its category said. The three counters ask for the device's kind each time (`kind_of`), so they stop judging it in the same moment.

What the source also shows:

- **Only IPv4 counts.** The access point hands over TCP SYNs and UDP frames over IPv4 to destinations that are not internal. Services used over IPv6 are invisible to the net, and phones and computers on a line with IPv6 use it a lot.
- **A service is a port, not a place.** A computer that only browses and reads mail may use few ports: web, name lookups, time, a push service. So staying at 16 or fewer is quite possible for an ordinary computer. That is an expectation, not a measurement.
- **The net does not cover the first day for two of the counters.** Missing names and many places have no learning time; they can report from the first minute while the kind is still single-purpose. A computer can be reported before it passes 16. Only the new-place counter (three learning days) and rule 128 (24 hours) are silent on day one.
- **After the first day the kind is never changed again.** A computer that was quiet or away on its first day stays single-purpose until it is pushed out of the table. Rule 128 then reports its new services, at most once an hour.
- **The 24 hours start with the first counted frame** to an outside address, not when the device joins. The table is kept by IP address and holds 64 devices: a new address, or a device pushed out and back, starts again.

So the net catches a busy computer within a day, and no more than that. Two numbers decide both ideas, and neither is known:

1. Of computers and phones: how many use more than 16 services over IPv4 in their first 24 hours, counted as the kernel counts?
2. Of smart-home devices: how many stay at 16 or fewer?

## 4. The positive sign: who sends `udhcp`

Published sources, not recordings:

- BusyBox's DHCP program sends a vendor class made of `udhcp` and the BusyBox version unless it is told otherwise.
- OpenWrt's DHCP client is that program. A recent change in its network scripts (commit `89d982d7`) suppresses the default only when the owner sets an own option 60, and its message states that the program otherwise sends its default string. A forum report shows `udhcp 1.25.1` leaving a router whose owner had set nothing.

So home routers and repeaters built on OpenWrt, and anything else built on BusyBox, send the sign. For storage boxes nothing published was found either way.

**Take as given:** with the positive sign, a second router behind heqk would be taken as single-purpose. No dataset needs to be spent to learn that.

## 5. What happens when such a box is judged

- **A router with people's computers behind it** appears to heqk as one address. If those computers bring it over 16 services in its first day, section 3 turns it general; until that moment missing names and many places can already report it. If it stays below (an idle repeater, a travel router with one quiet device), rule 128 and the counters would judge the traffic of whatever is behind it. No recording of ours holds such a box, so this cannot be measured here; it can only be left out by a second condition.
- **A storage box** uses few services. A backup to a place it never used, over 1 MB, would be reported by the new-place counter. That is arguably the report an owner wants, but it was never counted.

Possible second conditions, none tested, listed so that a later plan can choose one beforehand:

- **The packets' TTL.** Traffic that passed a router arrives with its TTL lowered by one: 63 or 127 where a device of its own sends 64 or 128. It is in every IPv4 packet and the kernel can read it. Some routers hide it, and it does nothing for a storage box.
- **The device announces services of its own** (mDNS or SSDP). This also leaves out many real targets: printers, cameras and hubs announce themselves too.

Not usable: "the device hands out addresses or answers DNS for others". A router with its own network behind it does that on its own side; heqk sees one address and none of those packets.

## 6. What a plan would have to measure, in this order

1. The two numbers of section 3, over IPv4 as the kernel counts, each on devices that were not used to choose the limit of 16.
2. Only if the positive sign still stands: its reach on smart-home devices other than the 27, one look at a set the data register names.

Each needs its own plan, the register's entry and the operator's yes before anything is opened.

## 7. Looked at and rejected, so that nobody starts again

- **Google's wifi_taxonomy** (github.com/NetworkDeviceTaxonomy/wifi_taxonomy, commit `ef24579394fc`): looked at by its code and file names only; its two DHCP files were not read and nothing was downloaded. Rejected for the question "how often are computers and phones not recognised": it has no vendor class, which alone decides Windows and Android; its Apple devices are of 2008 to 2018 and send other lists than today's; a DHCP line ties to a model only through a shortened address; the files are test fixtures.
- **UNSW's daily traces of 2016:** seven personal devices of the same age. The same age problem; kept in the register for another session's use.
- **The devices on the bench:** not asked. They are a household's devices; no such figures go into a public place, and the home study is shelved.

Sources: BusyBox commit list, 2005-09 (`--vendorclass`); OpenWrt commit `89d982d7` and the forum thread on `vendorid`; the kernel's `devid.rs`, `devbase.rs`, `devcounts.rs`, `newplace.rs` at main `4da3eb42f`.
