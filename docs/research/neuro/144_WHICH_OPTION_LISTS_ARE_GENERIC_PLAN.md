<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Doc 144: which DHCP option lists in the kernel's table are a program's and not a product's (plan)

**Status:** plan and program written. **The saved table is not opened for this yet.** The count runs once, after this plan and the program are on main and the data register has the use.

**Date:** 2027-01-02

## 1. Why

Doc 143 found two entries in the kernel's table of DHCP option 55 lists that name a product although the list is the default of a common DHCP program: nine of 27 study devices send one of them. The kernel session corrected both (hookprobe/hookprobe#1815, 2027-01-02) and asked one thing: it has no recordings, so it cannot tell which other entries are of that kind. It named two candidates, the lists entered as "Raspberry Pi OS" and "Ubuntu Desktop".

## 2. Question

Which option 55 lists do the 27 study devices send in their REQUESTs, how many different devices send each, with which vendor class, and what does the kernel's table call each list?

A list that two or more different products send is not a product's list. That is the only conclusion this count can carry.

## 3. Data

Doc 143's saved table, kept outside the repository: per device the DHCP discovers and requests, as frames. No recording is read again. The table holds host names and identifiers, so the program prints only: the list, the number of devices and REQUESTs, the first word of the vendor class (letters only, so `udhcp` without its version), and the table's name, category and confidence for that list. No host name, no address, no full vendor class, no device name.

This is a further use of the table and is entered in the register before the count.

## 4. Method

`tools/neuro-research/lab/option_lists.py count TABLE_DIR`:

- REQUESTs only, because the access point keeps a device's identity from a REQUEST only. A list is written as the kernel writes it: the numbers in the order sent, at most 24.
- One line per different list, most devices first.
- Result line: how many lists stand in the kernel's table, and which of those two or more devices send.

It also prints how many devices have no REQUEST and how many never send an option 55.

## 5. What each outcome means

- **A list in the table sent by two or more different products:** reported to the kernel session as a candidate of the same kind, with the vendor class word. Whether the entry goes or yields is its decision.
- **A list in the table sent by one device:** nothing follows. One device cannot show that a list is generic, and it cannot show that the entry is right for other products.
- **The two candidates the kernel session named do not appear:** said so. These devices are from 2016 and 2017; absence here says nothing about them.
- **A list not in the table:** listed, nothing follows.

No rule is tested and no threshold is set. Nothing is proposed for training.

## 6. Limits

27 devices of one laboratory, recorded from 2016-09-22 to 2017-04-13. The table's entries were written from newer devices. The count can show that a list is shared; it cannot show that an entry is right. Published default lists of DHCP programs (BusyBox udhcpc, ISC dhclient, dhcpcd, lwIP, systemd-networkd) are a second source for the same question and need no data; they are not part of this count.
