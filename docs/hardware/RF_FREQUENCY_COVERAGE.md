<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Frequencies: what is covered, by what, and how far

**Status:** reference, 2026-12-27. It records what exists; it decides nothing. The reasons behind each band are in
[`PERIMETER_USE_CASE_MATRIX.md`](../roadmap/PERIMETER_USE_CASE_MATRIX.md); the receiver is in
[`RF_RECEIVER_FPGA_EXPANSION.md`](RF_RECEIVER_FPGA_EXPANSION.md); the code is in [`os/rf`](../../os/rf/README.md).

## 1. Read this first

"Covered" can mean four things, and this page keeps them apart.

| Word used below | Means | True today of |
|---|---|---|
| **Listed** | The band is in the table, with its edges and where they were read | Every row of sections 2 and 3 |
| **Code** | Code in `os/rf` handles a signal there, tested on a host with made-up inputs (validation level V1) | The rows of section 5 |
| **Receiver** | A receiver that can tune there is fitted and its driver delivers what the code needs | **2.4 GHz and 5 GHz only, and only as Wi-Fi scan results and Bluetooth legacy advertising reports on the CM5.** No other receiver exists |
| **Validated** | Shown on hardware with a dated record (V3) | **Nothing on this page** |

So the honest summary is: the bands are listed, code exists for the rows of section 5, and nothing has been
received. Every part of the sensing is receive-only; nothing on this page is transmitted on.

A label from these tables says where a frequency lies in a published plan. It does not say what was transmitting
there or why, and it is never a reason for an alert.

## 2. Bands

Written from the data in [`os/rf/band-plan`](../../os/rf/band-plan/README.md) (`cargo run -p band-plan --example
table`); a test of that crate fails if a row here and the data differ. Tier 1 is what the use cases need first;
tier 2 waits. The duty-cycle limit is the plan's figure for one device over an observation period the plan
defines, a continuous hour; it is context for a reader. `slice-airtime` sets the time on air in a slice beside it and names no device.

| Band | For | Tier | One device's duty-cycle limit | Read at |
|---|---|---|---|---|
| 406 to 406.1 MHz | distress beacons | 2 | — | 47 CFR part 80 (United States; the ITU and IMO texts were not opened) |
| 433.05 to 434.79 MHz | short-range devices | 1 | — | CEPT ERC Recommendation 70-03, Annex 1 |
| 758 to 803 MHz | mobile downlink, band 28 | 2 | — | 3GPP TS 38.104, Table 5.2-1 |
| 791 to 821 MHz | mobile downlink, band 20 | 2 | — | 3GPP TS 38.104, Table 5.2-1 |
| 863 to 870 MHz | short-range devices | 1 | — | CEPT ERC Recommendation 70-03, Annex 1 |
| 863 to 865 MHz | short-range devices | 1 | — | CEPT ERC Recommendation 70-03, Annex 1 |
| 865 to 868 MHz | short-range devices | 1 | — | CEPT ERC Recommendation 70-03, Annex 1 |
| 868 to 868.6 MHz | short-range devices | 1 | — | CEPT ERC Recommendation 70-03, Annex 1 |
| 868.2 to 868.4 MHz | light-aircraft position broadcasts | 1 | — | FLARM frequently asked questions; EASA frequently asked question 141893 |
| 868.6 to 868.7 MHz | alarms | 1 | 1 % | CEPT ERC Recommendation 70-03, Annex 7 |
| 868.7 to 869.2 MHz | short-range devices | 1 | — | CEPT ERC Recommendation 70-03, Annex 1 |
| 869.2 to 869.25 MHz | social alarms | 1 | 0.1 % | CEPT ERC Recommendation 70-03, Annex 7 |
| 869.25 to 869.3 MHz | alarms | 1 | 0.1 % | CEPT ERC Recommendation 70-03, Annex 7 |
| 869.3 to 869.4 MHz | alarms | 1 | 1 % | CEPT ERC Recommendation 70-03, Annex 7 |
| 869.4 to 869.65 MHz | short-range devices | 1 | — | CEPT ERC Recommendation 70-03, Annex 1 |
| 869.65 to 869.7 MHz | alarms | 1 | 10 % | CEPT ERC Recommendation 70-03, Annex 7 |
| 869.7 to 870 MHz | short-range devices | 1 | — | CEPT ERC Recommendation 70-03, Annex 1 |
| 902 to 928 MHz | short-range devices (United States) | 2 | — | 47 CFR 15.247 (United States) |
| 925 to 960 MHz | mobile downlink, band 8 | 2 | — | 3GPP TS 38.104, Table 5.2-1 |
| 1432 to 1517 MHz | mobile downlink only, band 75 | 2 | — | 3GPP TS 38.104, Table 5.2-1 |
| 1805 to 1880 MHz | mobile downlink, band 3 | 2 | — | 3GPP TS 38.104, Table 5.2-1 |
| 1880 to 1900 MHz | cordless telephones | 2 | — | ETSI EN 300 175-2, section 4.1 |
| 2110 to 2170 MHz | mobile downlink, band 1 | 2 | — | 3GPP TS 38.104, Table 5.2-1 |
| 2400 to 2483.5 MHz | wideband data | 1 | — | CEPT ERC Recommendation 70-03, Annex 3 |
| 2570 to 2620 MHz | mobile both directions (time division), band 38 | 2 | — | 3GPP TS 38.104, Table 5.2-1 |
| 2620 to 2690 MHz | mobile downlink, band 7 | 2 | — | 3GPP TS 38.104, Table 5.2-1 |
| 2900 to 3100 MHz | marine radar | 2 | — | 47 CFR part 80 (United States; the ITU and IMO texts were not opened) |
| 3300 to 3800 MHz | mobile both directions (time division), band 78 | 2 | — | 3GPP TS 38.104, Table 5.2-1 |
| 5150 to 5350 MHz | wideband data | 2 | — | EU Decisions 2022/179 and 2021/1067 (read at a mirror; no second source) |
| 5470 to 5725 MHz | wideband data | 2 | — | EU Decisions 2022/179 and 2021/1067 (read at a mirror; no second source) |
| 5725 to 5875 MHz | short-range devices | 1 | — | CEPT ERC Recommendation 70-03, Annex 1 |
| 5855 to 5875 MHz | vehicle messages, non-safety | 2 | — | CEPT ERC Recommendation 70-03, Annex 5 |
| 5875 to 5935 MHz | vehicle messages, safety | 2 | — | Commission Implementing Decision (EU) 2020/1426, Article 3 |
| 5945 to 6425 MHz | wideband data | 2 | — | EU Decisions 2022/179 and 2021/1067 (read at a mirror; no second source) |
| 9300 to 9500 MHz | marine radar | 2 | — | 47 CFR part 80 (United States; the ITU and IMO texts were not opened) |

## 3. Stated frequencies

Services that are one frequency. No width is given because none was read.

| Frequency | For | Tier | Read at |
|---|---|---|---|
| 121.5 MHz | emergency and beacon homing | 2 | 47 CFR part 80 (United States; the ITU and IMO texts were not opened) |
| 156.525 MHz | ship calling and distress, channel 70 | 2 | 47 CFR part 80 (United States; the ITU and IMO texts were not opened) |
| 161.975 MHz | ship position broadcasts, channel 1 | 1 | 47 CFR part 80 (United States; the ITU and IMO texts were not opened) |
| 162.025 MHz | ship position broadcasts, channel 2 | 1 | 47 CFR part 80 (United States; the ITU and IMO texts were not opened) |
| 868.1 MHz | long-range network default channel | 2 | LoRa Alliance RP002-1.0.3, section 2.4.2 |
| 868.3 MHz | long-range network default channel | 2 | LoRa Alliance RP002-1.0.3, section 2.4.2 |
| 868.5 MHz | long-range network default channel | 2 | LoRa Alliance RP002-1.0.3, section 2.4.2 |
| 978 MHz | aircraft position broadcasts (United States) | 2 | 14 CFR 91.225 (United States) |
| 1090 MHz | aircraft position broadcasts | 1 | 14 CFR 91.225 (United States) |
| 1176.45 MHz | satellite navigation | 2 | ESA Navipedia signal plans (the interface documents were not opened) |
| 1207.14 MHz | satellite navigation | 2 | ESA Navipedia signal plans (the interface documents were not opened) |
| 1227.6 MHz | satellite navigation | 2 | ESA Navipedia signal plans (the interface documents were not opened) |
| 1561.098 MHz | satellite navigation | 2 | ESA Navipedia signal plans (the interface documents were not opened) |
| 1575.42 MHz | satellite navigation | 1 | ESA Navipedia signal plans (the interface documents were not opened) |

## 4. By environment

The same frequencies, arranged the way the question is asked: what is around a car, a home, a phone mast, a
boat. It answers the owner's research notes of 2026-12-27 line by line. "Read at" names the document the figure
was read in on 2026-12-27; a figure of the notes that could not be read anywhere is marked **not read** and
nothing may rely on it. "Reached by" names the receiver of section 6 that can tune there; none but the CM5's own
radios exists.

### 4.1 Vehicle

| What | Frequency | Read at | Reached by | What can be reported |
|---|---|---|---|---|
| Car-to-key field of keyless entry; immobilisers | 119 to 135 kHz | CEPT ERC Rec. 70-03 Annex 9; 120 to 135 kHz in Francillon et al., NDSS 2011 | Nothing | Nothing. A relay of this field leaves nothing a third receiver can tell from normal use |
| Remote key, Europe | 433.05 to 434.79 MHz; 868 to 868.6 MHz | CEPT ERC Rec. 70-03 Annex 1 | Sub-GHz radio; receiver unit | Reception degraded in the band, or something staying on air there. Not that a lock press failed, and not who |
| Remote key, North America | 315 MHz. The United States rule for such transmitters names no frequency: it covers 40.66 to 40.7 MHz and everything above 70 MHz | Garcia et al., USENIX Security 2016; 47 CFR 15.231 | Sub-GHz radio; receiver unit | Same |
| Tyre-pressure sensors | 433.92 MHz in Europe; 315 MHz where a sensor is set for the United States | Rouf et al., USENIX Security 2010; a sensor maker's instructions. No regulator's text was found | Sub-GHz radio; receiver unit | Occupancy only. The sensor's identifier is never decoded or stored |
| Digital key, Bluetooth; tracker tags | Advertising on 2402, 2426 and 2480 MHz | Bluetooth Core Specification 6.0, Vol 6 Part B | CM5 | Counts by kind of sender; no address kept |
| Digital key, ultra-wideband | Channel 9, centre 7987.2 MHz, about 7.7 to 8.3 GHz; channel 5, centre 6489.6 MHz, a former alternate | Car Connectivity Consortium, 2025; centres from a chip maker's product brief | Nothing | Nothing |
| Vehicle-to-vehicle messages | 5855 to 5875 MHz (non-safety); 5875 to 5935 MHz (safety) | The first: CEPT ERC Rec. 70-03 Annex 5. The second: Commission Implementing Decision (EU) 2020/1426, Article 3 (urban rail only in 5925 to 5935 MHz) | Receiver unit | Occupancy. Not decoded |
| In-car Wi-Fi | As 4.2 | | CM5 | As 4.2 |
| Telematics modem | As 4.3 | | Receiver unit | Downlink level only |
| Satellite navigation | 1575.42 MHz; 1176.45, 1207.14, 1227.6, 1561.098 MHz | ESA Navipedia | Navigation module; receiver unit | Reception degraded; from a module, its gain control and carrier-to-noise moving together or apart |
| Radar | 24.05 to 24.25 GHz; 76 to 81 GHz | CEPT ERC Rec. 70-03 Annex 5 | Nothing | Nothing |

### 4.2 Home and small office

| What | Frequency | Read at | Reached by | What can be reported |
|---|---|---|---|---|
| Contactless cards and tags | 13.56 MHz, in the band 13.553 to 13.567 MHz | NFC Forum; CEPT ERC Rec. 70-03 Annex 9 | Nothing (below 70 MHz; a reader's field reaches centimetres) | Nothing |
| Low-frequency access tags | 119 to 135 kHz | CEPT ERC Rec. 70-03 Annex 9 | Nothing | Nothing |
| UHF tag readers | 865 to 868 MHz; reader channels at 865.7, 866.3, 866.9 and 867.5 MHz, 200 kHz each | CEPT ERC Rec. 70-03 Annex 11 | Sub-GHz radio; receiver unit | Occupancy |
| Remotes, weather sensors, doorbells | 433.05 to 434.79 MHz | CEPT ERC Rec. 70-03 Annex 1 | Sub-GHz radio; receiver unit | Occupancy; reception degraded |
| Alarm sensors and panels | 868.6 to 868.7, 869.25 to 869.3, 869.3 to 869.4, 869.65 to 869.7 MHz; social alarms 869.2 to 869.25 MHz | CEPT ERC Rec. 70-03 Annex 7 | Sub-GHz radio; receiver unit | Something staying on air in a slice; reception degraded there. The narrow set-up exists (`Config::narrow`), with thresholds not yet chosen on recordings (backlog U-2) |
| Long-range sensor networks | 863 to 870 MHz; default channels 868.1, 868.3, 868.5 MHz | CEPT ERC Rec. 70-03 Annex 1; LoRa Alliance RP002-1.0.3 | Sub-GHz radio; receiver unit | Occupancy per channel |
| Home-automation mesh, sub-GHz (Z-Wave) | Europe 868.4 and 869.85 MHz; United States 908.4 and 916 MHz. A long-range variant in Europe: not read | The chip maker's regional table, which calls itself reference only. The ITU recommendation was not reached | Sub-GHz radio; receiver unit | Occupancy |
| Energy-harvesting switches (EnOcean) | 868.3 MHz in Europe; 315 MHz in the United States | The maker's knowledge base. The ISO text was not read | Sub-GHz radio; receiver unit | Occupancy |
| Zigbee and Thread (802.15.4) | Channels 11 to 26, 2405 to 2480 MHz, 5 MHz apart. Sub-GHz: one channel at 868.3 MHz in Europe, ten from 906 to 924 MHz in North America | Two chip makers' data sheets (the standard is paywalled) | The board's 802.15.4 radio; receiver unit | Occupancy per channel; no address kept |
| Matter | Not a radio: it runs over Wi-Fi, Thread and Ethernet | Connectivity Standards Alliance | | Whatever its carrier allows |
| Bluetooth | 2400 to 2483.5 MHz; 40 channels 2 MHz apart, 2402 to 2480 MHz; advertising on 2402, 2426 and 2480 MHz | Bluetooth Core Specification 6.0, Vol 6 Parts A and B | CM5 | Counts by kind of sender; Remote ID broadcasts |
| Wi-Fi | 2400 to 2483.5 MHz; 5150 to 5350 and 5470 to 5725 MHz; 5945 to 6425 MHz | CEPT ERC Rec. 70-03 Annex 3; EU decisions read at a mirror | CM5 for 2.4 and 5 GHz; nothing fitted for 6 GHz | Networks by band; our own name on a foreign address (backlog U-6, not written) |
| Cordless telephones | 1880 to 1900 MHz | ETSI EN 300 175-2 | Receiver unit | Occupancy. Voice is never decoded |
| Video downlinks and other wide links | 5725 to 5875 MHz | CEPT ERC Rec. 70-03 Annex 1 | Receiver unit | Something staying on air: where, how wide, what share of the time |

### 4.3 Mobile networks

Band edges are 3GPP's: TS 38.104 V18.15.0 Tables 5.1-1, 5.2-1 and 5.2-2 for 5G NR, and TS 36.104 V18.8.0
Table 5.5-1 for LTE, both read in the ETSI editions. An LTE band and the NR band of the same number have the
same edges in every row below except where both are given. 3GPP defines **FR1 as 410 to 7125 MHz**, **FR2-1 as
24 250 to 52 600 MHz** and **FR2-2 as 52 600 to 71 000 MHz**.

What is done in any of these bands is one thing only: the level of the downlink is watched, and "reception
degraded in band X" is reported when it leaves its calibrated range. **No identity, no cell parameter and no
parser, in any band.** A band being in the standard does not mean an operator uses it where the node is.

**Europe.** The bands that match what Romania has awarded (700, 800, 900, 1500, 1800, 2100, 2600 MHz and
3400 to 3800 MHz; 26 GHz not awarded), by the regulator's press releases. Their downlinks are in section 2,
band 32 inside n75 and n78 standing for the awarded part of n77.

| Band (LTE / NR) | Uplink, MHz | Downlink, MHz | Mode | Reached by the receiver unit |
|---|---|---|---|---|
| 28 / n28 | 703 to 748 | 758 to 803 | FDD | Yes |
| 20 / n20 | 832 to 862 | 791 to 821 | FDD | Yes |
| 8 / n8 | 880 to 915 | 925 to 960 | FDD | Yes |
| 32 | none | 1452 to 1496 | Downlink only, with carrier aggregation | Yes |
| n75 | none | 1432 to 1517 | Downlink only | Yes |
| 3 / n3 | 1710 to 1785 | 1805 to 1880 | FDD | Yes |
| 1 / n1 | 1920 to 1980 | 2110 to 2170 | FDD | Yes |
| 7 / n7 | 2500 to 2570 | 2620 to 2690 | FDD | Yes |
| 38 / n38 | 2570 to 2620 | 2570 to 2620 | TDD | Yes |
| n78 | 3300 to 3800 | 3300 to 3800 | TDD | Yes |
| n77 | 3300 to 4200 | 3300 to 4200 | TDD | Yes |

**North America.** The grouping is the owner's research notes'; which operator uses which band was not read.
None of these is in section 2, and nothing selects a region at run time. 3GPP's own note restricts n77 to
3450 to 3550 and 3700 to 3980 MHz in the United States.

| Band (LTE / NR) | Uplink, MHz | Downlink, MHz | Mode | Reached by the receiver unit |
|---|---|---|---|---|
| 71 / n71 | 663 to 698 | 617 to 652 | FDD | Yes |
| 12 / n12 | 699 to 716 | 729 to 746 | FDD | Yes |
| 13 / n13 | 777 to 787 | 746 to 756 | FDD | Yes |
| 14 / n14 | 788 to 798 | 758 to 768 | FDD | Yes |
| 26 / n26 | 814 to 849 | 859 to 894 | FDD | Yes |
| 5 / n5 | 824 to 849 | 869 to 894 | FDD | Yes |
| 4 | 1710 to 1755 | 2110 to 2155 | FDD | Yes |
| 66 / n66 | 1710 to 1780 | 2110 to 2200 | FDD | Yes |
| n70 | 1695 to 1710 | 1995 to 2020 | FDD | Yes |
| 2 / n2 | 1850 to 1910 | 1930 to 1990 | FDD | Yes |
| 25 / n25 | 1850 to 1915 | 1930 to 1995 | FDD | Yes |
| 30 / n30 | 2305 to 2315 | 2350 to 2360 | FDD | Yes |
| 41 / n41 | 2496 to 2690 | 2496 to 2690 | TDD | Yes |
| 48 / n48 | 3550 to 3700 | 3550 to 3700 | TDD | Yes |
| n77 | 3300 to 4200 | 3300 to 4200 | TDD | Yes |
| n79 | 4400 to 5000 | 4400 to 5000 | TDD | Yes |

**The top of FR1.** Shared-spectrum bands that sit over the 5 and 6 GHz wideband-data bands.

| NR band | Range, MHz | Reached by the receiver unit |
|---|---|---|
| n46 | 5150 to 5925 | Yes |
| n102 | 5925 to 6425 | Up to 6000 MHz only |
| n96 | 5925 to 7125 | Up to 6000 MHz only |
| n104 | 6425 to 7125 | No |

**Millimetre wave (FR2).** The whole of 3GPP's table. **None is reached**: the receiver unit stops at 6 GHz,
and no receiver for these bands is planned.

| NR band | Range, MHz | Mode |
|---|---|---|
| n258 | 24 250 to 27 500 | TDD |
| n257 | 26 500 to 29 500 | TDD |
| n261 | 27 500 to 28 350 | TDD |
| n260 | 37 000 to 40 000 | TDD |
| n259 | 39 500 to 43 500 | TDD |
| n262 | 47 200 to 48 200 | TDD |
| n263 | 57 000 to 71 000 | TDD |

### 4.4 Boat and airfield

| What | Frequency | Read at | Reached by | What can be reported |
|---|---|---|---|---|
| Ship position broadcasts | 161.975 and 162.025 MHz, 25 kHz each | 47 CFR part 80 (United States) | Receiver unit; a dedicated receiver | Occupancy today. `ais-decoder` reads the position reports from a receiver's lines of text or raw samples of a channel (backlog U-3, host tests only); no receiver is chosen |
| Ship calling and distress, channel 70 | 156.525 MHz | 47 CFR part 80 | Receiver unit | Occupancy; reception degraded. Calls are not decoded |
| Distress beacons | 406 to 406.1 MHz; homing on 121.5 MHz | 47 CFR part 80 | Receiver unit | Energy on either |
| Marine radar | 2900 to 3100 MHz; 9300 to 9500 MHz | 47 CFR part 80 | Receiver unit for the first; nothing for the second | The first: a pulse train as bursts |
| Aircraft position broadcasts | 1090 MHz; 978 MHz in the United States | 14 CFR 91.225 | Receiver unit; a dedicated receiver | Occupancy today. `adsb-decoder` reads the 1090 MHz position and velocity reports from a receiver's frames or raw samples (backlog U-4, host tests only); 978 MHz is not read; no receiver is chosen |
| Light aircraft and gliders | 868.2 to 868.4 MHz | The makers' and the agency's published answers | Sub-GHz radio; receiver unit | Occupancy today. `adsl-decoder` reads the position reports in the agency's published format from a packet's bytes or raw samples (host tests on made-up packets only); older formats there are not read; no receiver is chosen |
| Aeronautical voice | 118 to 136.975 MHz | 47 CFR 87.173 | Receiver unit | Occupancy only. Voice is never decoded |
| Satellite navigation | As 4.1 | | | As 4.1 |

## 5. What the code does there today

All of it is host-tested only. "Any band" means the code is told the band by its set-up and knows no frequency
of its own.

| Where | What is handled | Crate | What it reports |
|---|---|---|---|
| 2400 to 2483.5 MHz, Bluetooth advertising (2402, 2426 and 2480 MHz) | Remote ID messages in legacy advertising service data | `remoteid-decoder`, `rid-ingest` | The aircraft's position broadcast; what it claims about a person is left out unless the site keeps it |
| 2400 to 2483.5 MHz and 5 GHz, Wi-Fi channels 6 and 149 and others | Remote ID in a beacon's vendor element; in a NAN service discovery frame (read, but no driver delivers such frames) | `remoteid-decoder`, `rid-ingest` | Same |
| 2400.4 to 2479.4 MHz, 80 channels | An ExpressLRS control link: channel plan, packet interval, hop cadence | `elrs-detector` | A detection, Medium at most. No content is read |
| 863.275 to 869.575 MHz, 13 channels | The same, European plan | `elrs-detector` | Same |
| 865.375 to 866.95 MHz (4); 433.1 to 434.45 MHz (3); 433.42 to 434.42 MHz (3) | The same, other regional plans | `elrs-detector` | Same |
| 903.5 to 926.9 MHz (40); 915.5 to 926.9 MHz (20); 920.5 to 924.7 MHz (8); 433.25 to 438 MHz (8); 423.5 to 438 MHz (20) | The same, plans used outside Europe | `elrs-detector` | Same. Of these, 902 to 928 MHz is in section 2 as a United States band; the 433 MHz plans used outside Europe reach past the European band's edges |
| Any band | An emitter hopping in frequency on a steady clock, of no known protocol | `hop-detector`, `burst-sorter` | A detection, confidence 40 of 100 at most. On twelve published recordings around 2.44 GHz, one drone each, it fired for 7 of the 9 that hop and none of the 3 that do not |
| Any band; written with 5725 to 5875 MHz in mind | An emitter that stays on one frequency (a video downlink), and one that switches at a fixed period | `steady-detector` | A detection, confidence 50 of 100 at most (40 for a period). It says something stays on air, never what |
| The five alarm slices of 863 to 870 MHz (868.6, 869.2, 869.25, 869.3 and 869.65 MHz) | What is on air in a slice, added up over one hour | `slice-airtime` | The time on air beside what the plan allows one device, when it is more than a set number of times that. It names no device and no cause; a slice is watched only by the bins that lie wholly in it |
| Any band | Bursts of energy: start, duration, centre, width | `burst-extract`, `iq-spectrum` | Observations |
| Any band | The band's noise floor against a calibrated range | `sensor-detect` (`reception`) | "Reception degraded in band X" and "restored" (OP-12). Never a cause |
| Any band a DJI aircraft uses | The DroneID broadcast, from raw samples of the 10 MHz it is in; read from three published recordings, and by no receiver of ours; which channel it is on has to be known, and one was seen at 2444.5 MHz | `dji-droneid-signal`, `dji-droneid-decoder` | The aircraft's position broadcast |
| 2.4 GHz and 5 GHz scans | How many senders of each kind a scan sees, and when that changes; no address kept | `radio-environment` | Change records |
| Any band | A file of raw samples through the whole chain; around 162 MHz, 868.3 MHz and 1090 MHz also through the readers of those rows below, and at 15.36 million samples a second through the DroneID reader | `capture-replay` | The chain's counts and a score against stated stretches; counts of ships', aircraft's and DJI drones' position reports |
| 161.975 and 162.025 MHz | Ships' position reports, from a receiver's lines of text or from raw samples of one channel at 38 400 to 192 000 a second (made-up samples and one published recording). No receiver is chosen | `ais-decoder` | The position a sender claims, and "implausible track" for two reports that cannot both be true. The message with a vessel's name is not read |
| 1090 MHz | Aircraft position and velocity reports, from frames of 14 bytes or from raw samples of the band at 2 to 20 million a second (made-up samples and one published recording). No receiver is chosen | `adsb-decoder` | The position, altitude and velocity a sender claims, and "implausible track" for two places that cannot both be true. The message with a call sign is not read |
| 868.2 and 868.4 MHz | Position reports of light aircraft, gliders and some drones in the format EASA publishes, from a packet's bytes or from raw samples of one channel at 400 000 to 2 million a second (made-up samples only). No receiver is chosen | `adsl-decoder`, `track-check` | Same as for 1090 MHz, and whether the sender says it is a drone |
| 1575.42 MHz | How well a u-blox M8 or F10 navigation module receives, from its own reports of gain and carrier to noise (made-up reports only; no module has been connected) | `navigation-health` | "Reception degraded" when both fell (OP-12), a fall of the gain with a rise of the carrier as a fact of its own, a lost fix or an antenna fault (OP-11). No position is read |

No code exists yet for: a separated tracker tag. The
watch for our network name on an address outside our own set exists (`radio-environment`, host tests only). The aircraft broadcast on 978 MHz used in the United States is another format; it is not read and is not a backlog item. For the 433 MHz and 863 to 870 MHz bands the narrow set-up of
`steady-detector` exists and is tested on made-up spectra; its thresholds wait for recordings. The time on
air in an alarm slice over one hour is set beside one device's limit by `slice-airtime`, on made-up spectra and one published recording of 51 s, which set no threshold; a meter beside the detector counts each slice's own bins, so short transmissions are counted too. They are backlog items U-2, U-6 and U-7 of [`SPECTRUM_AWARE_BACKLOG.md`](../roadmap/SPECTRUM_AWARE_BACKLOG.md).

## 6. Which receiver reaches what

| Receiver | Reaches | Exists |
|---|---|---|
| The CM5's own Wi-Fi and Bluetooth | 2.4 GHz and 5 GHz, as scan results and legacy advertising reports. No raw frames (ADR 0042); the advertising payload is discarded today (backlog R0-1) | Yes |
| A small sub-GHz radio (150 to 960 MHz by its maker's page) | 433 MHz, 863 to 870 MHz, 902 to 928 MHz, the ship channels | No |
| The HookProbe board's 802.15.4 radio | Channels 11 to 26, 2405 to 2480 MHz | No (step R1) |
| The Ethernet receiver unit, 70 MHz to 6 GHz | Every row of sections 2 and 3 except 9300 to 9500 MHz and the part of 5945 to 6425 MHz above 6 GHz; in section 4, everything from 70 MHz to 6 GHz | No (ADR draft `rf-sensing`) |
| A navigation module | 1575.42 MHz and the second frequencies, as its own gain-control and carrier-to-noise reports | No |

## 7. Out of reach

| Frequency | What is there | Why not |
|---|---|---|
| 120 to 135 kHz | The car-to-key side of keyless entry | Below every receiver; reaches 1 to 2 m |
| 6.2 to 8.3 GHz | Ultra-wideband digital keys | Above the unit's 6 GHz |
| 9300 to 9500 MHz; 24.05 to 24.25, 76 to 81 GHz | Marine and automotive radar | Above the unit's 6 GHz |
| Above 24.25 GHz | Millimetre-wave mobile bands | Above the unit's 6 GHz |

## 8. Known gaps

- **Read at a maker's page only, so in section 4 and not in the data:** the Z-Wave and EnOcean frequencies, the
  802.15.4 channel plans, the ultra-wideband channel centres, the tyre-sensor frequencies.
- **Not read at all:** a long-range Z-Wave variant in Europe (the notes' 864.4 MHz stays unsupported); the ITU
  recommendation for Z-Wave, whose site could not be reached from this machine; the widths of the single
  frequencies of section 3; the marine VHF band as a whole.
- **Not in the data although read:** the Bluetooth and 802.15.4 channel centres and the Wi-Fi channel numbers
  (section 2 has the bands they lie in); mobile uplinks and every mobile band outside Europe (section 4.3).
- **Duty-cycle limits** of the general 863 to 870 MHz slices, which depend on the power used.
- **Stand-in sources:** United States rules for maritime and aviation figures, a mirror for two EU decisions, an
  encyclopaedia page for the navigation frequencies. Each says so in its row.
- **Which operator uses which mobile band**, in any country, beyond the list of what Romania has awarded.

## 9. What is never collected, whatever the band

No content of a link between two parties. No cellular subscriber or equipment identity. No tyre-sensor
identifier. No hardware address of somebody else's device (counted, not kept). See the use-case matrix,
section 1.
