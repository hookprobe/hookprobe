<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# rf-fuzz

Checks for the code in this workspace that reads bytes an unknown sender chose, and twenty-one
for code a step further in: the reader of a recording of samples with the transform
behind it, the sorter of a list of bursts with the two detectors of hoppers behind it,
the whole path from spectra to events, the stage that forms hypotheses from times of
several clocks, the arithmetic that says in what area an emitter lies, the rules for
which image a sensor unit starts with the store their state is kept in, the check on
two position reports of one sender, the clock that evidence is timed by, the tally of time
on air in a slice within an hour, the meter that counts that time from spectra, the
model of the evidence graph's tables, the lookups of the band plan, the exchange between
two nodes, what the two are said to have measured at once, how the clock of one is
measured from the other, two whole nodes from what they measure to what they find that
both heard, a node whose power goes at any moment with what it keeps across it, a
node with its store and three peers whose records share its places, the meter of
the energy on each 802.15.4 channel, the follower of what those channels show, and the
filter that cuts one channel out of a band of samples. Each
check takes any byte
string, runs the code on it, and panics when something that must hold for every input
does not. See the workspace [README](../README.md).

Backlog item R0-2 of
[`SPECTRUM_AWARE_BACKLOG.md`](../../../docs/roadmap/SPECTRUM_AWARE_BACKLOG.md) asks, at its
first validation level, for "unit tests + fuzz target with a seed corpus" for the Remote ID
parser, and the same document lists "malformed event inputs" for new parsers and ingest as
still to add. Item I-1 asks the same for the sensor-ingest service, and the unit's reader of
commands from its node and the node's path from a record taken to an event are checked the
same way. This crate and
`tools/fuzz/heqk-rf` are that, at that level only.

| Check | Code under test | Beyond "it does not crash" |
|---|---|---|
| `rid_message` | `remoteid-decoder`: messages, message packs, authentication pages | A message is refused only for the stated reasons; bytes after it change nothing; a pack yields the number of messages it declares; a refused or repeated authentication page changes nothing; joined data only for a complete set. Of a payload's values, the first of each kind is the record's, and **every other value that is not the one kept is counted, and nothing else is**, against a second account taken message by message |
| `rid_framing` | `remoteid-decoder` and `rid-ingest`: Bluetooth advertising data, HCI report events, Wi-Fi beacon elements, scan results, NAN frames | Whatever a reader hands back is a part of its input; a payload sits behind the identifiers the reader documents, in a structure whose own length covers exactly that payload; reports stay inside the event's own length; a fragment is never read as a payload; a scan result has a name, of at most 32 bytes, exactly when it is taken, and a node's own-name watch calls it ours, outside or not its name by the name and address alone |
| `rid_ingest` | `rid-ingest`: the whole path with its state, on a sequence of events at times that may jump or go back | The count returned is the number of tracks handed on; every track is an unverified claim with positions on the globe; the table never holds more than its size (run at two and at eight); the joiner's counters never go down; after the time to live, nobody is followed. Signature pages that come before anything else of their sender are in the first track it gets, byte for byte as an account beside the table has them, and cost nobody an entry |
| `radio_environment` | `radio-environment`: the count of what the scans see, on a sequence of Bluetooth reports and Wi-Fi scan results in passes that end, are given up, or end before they began | One census per pass, after at most one record per class; the census counts the reports fed and never more addresses than reports; a baseline once per class and no change before it; every change starts where the last record left off and is at or over the threshold; hearing every report twice changes no record (run at a threshold of one and at the starting values) |
| `sensor_ingest` | `sensor-ingest`: the reader of a record from a sensor unit and the table that takes or refuses it, on records through two sensors' channels at times that may jump or go back | A record read, a list of bursts included, is written back byte for byte; a record taken is what its bytes hold, names its own sensor and was never taken before; a refused record changes nothing the table knows; every record is counted once; no more get past the rate than the burst and the rate allow; time passing marks a sensor silent once and changes nothing else (run under ordinary limits and under limits so wide that nearly every readable record reaches the replay rule) |
| `sensor_command` | `sensor-command` and `sensor-unit`'s `on_command`: a unit's reader of commands from its node, on datagrams that arrive with or without a channel, across restarts, at times that may jump or go back | A command read is written back byte for byte; a command taken was readable, came on an open channel, names this sensor and this boot and has a number above the last one taken; what is handed on is inside the image's tables; a time taken answers the last heartbeat of the channel once, and its bound holds the node's time and the node's time plus the round trip; a refused command changes nothing but a count |
| `sensor_detect` | `sensor-detect` behind `sensor-ingest`'s table: one sensor's records into windows of bursts and the hopping detectors, broadcast messages into the Remote ID and DroneID decoders, on whatever times, offsets, frequencies and message bytes a unit sends | An estimate of common time exactly when there is a bound and a source; windows numbered in order, on the grid, never overlapping within a boot and never longer than one grid step; every firing inside its window and counted in it, an Observation of low confidence whose bound is the window's; a broadcast is a claim with no personal data unless the set-up keeps it; an aggregate passed on as stated; every burst taken, in a record of its own or in a list, is in a window or counted late; the reports of observations a unit dropped add up to its heartbeat's count, and the count of record numbers passed over is exact; a noise floor is passed on as stated, and a watch fed those floors (under two set-ups of ranges and times) says reception is degraded only on a reading shown outside its range that ends a stretch longer than the set time, says it is restored only after it said degraded and on a reading shown inside, says neither twice in a row, and states a length only within one boot (run with a list of 256 and windows of 400 ms, and with a list of 4, windows of 50 ms and the widest clock figures) |
| `dji_droneid` | `dji-droneid-decoder` and the record made from a frame | Refused only when too short; text within its field; every position given is on the globe; a record exactly when the frame passes the plausibility gate, which asks for its CRC, and says something. Each input is tried again with the CRC that belongs to it |
| `ais_line` | `ais-decoder`: lines of text from a receiver of ships' position broadcasts, the two position reports in them, and the check on two places in a row | A line is read or refused and nothing else; a line read has the checksum it states, and one character changed is refused for it; a report comes only from one line of the stated length with every field inside its width; any other message is named and not read; a place is given exactly when it is on the globe; the distance between two places is the same both ways. What the tracker of several senders is handed for a report is the sender's number, its place and the time given, and nothing for any other line; **every report with a place is ruled on against the same sender's last one**, however many senders' lines lie between, with one place in the tracker for every sender heard |
| `adsb_frame` | `adsb-decoder`: frames of 14 bytes as aircraft broadcast them, the position and velocity reports in them, the place from two reports or from one beside a place, and the check on two places in a row | A frame is read or refused and nothing else, and only at 14 bytes, in format 17 or 18, with a parity that holds; each frame is also read with the right parity put in, and then one bit changed is refused; every field of a report is inside its range, and "no information" and a full field are never a measurement; any other message is named and not read; a pair gives a place on the globe or none, and the later report beside that place gives it again. The keeper of several senders pairs **each position report with the same sender's last of the other format and no other sender's**, when that is no older than the set time; a frame that is no position report is not taken; a keeper with two places that forgets gives no place one that forgets nothing does not; the books say what every report gave; and a sender's first place, and no other, is its first in the tracker |
| `burst_list` | `burst-sorter`, `hop-detector` and `elrs-detector`: a list of bursts, each a time and a frequency, as a band may hold them (a set-up byte says what a frequency byte means, where the times start and how coarse they are; at most 272 bursts, of which the sorter examines 256) | Under both of the sorter's set-ups (trains on one frequency first, and timing alone): at most eight groups; every burst examined is in one group or in none, and the counts add up; a group's band is its members' lowest and highest frequency, it has at least the fewest bursts a group may have, and its fill is a percentage; a group copied out is its members in time order, whole or cut to the room given; the same list sorts the same way twice, and the same way when every burst is half a second later and 3 MHz higher; a group no wider than the frequency tolerance is never called a hopper; a firing's counts stay inside its group, its frequencies inside the group's band and its confidence under the rule's most; the count of groups a rule fired on is the count of firings |
| `spectra` | `spectrum-ingest` with `burst-extract`, `burst-sorter`, the two detectors of hoppers and `steady-detector` inside it: frames of 64 levels, as a band may hold them at whatever times a front end states (a set-up byte chooses the band, whether the floor has a calibrated range, the end of the time counter, and a floor that moves; steps then set one of four emitters or let frames go by; the next frame's time may be the same again, 300 ms on, or 2.5 ms back; at most 3 000 frames) | Every frame of the right length is taken whatever its time, and nothing stops; the reports' frames add up to the frames fed, windows are numbered from 0, and a report's counts are the events sent since the report before, all naming its window; a firing on a group of bursts is a Detection, never an identity and never an alert alone, under its rule's most, of a group inside the band; a span lies inside the band, and a rule for what stays on air fires only on the span reported just before it, inside its thresholds; mean level and floor lie between the lowest and highest level fed; reception events come only with a calibrated range, in turn, after the report of the window that establishes them, with a floor on the side of the range they say; the same frames give the same events twice, one second later the same events one second later, and 40 dB higher the same events with every absolute level 40 dB higher |
| `correlate` | `rf-correlate`: firings of the two rules for hoppers, frames of location broadcasts and spans from four receivers, in any order, at any times, each with whatever bound its caller states (a set-up byte, then three bytes a step, at most 300 steps; a time may be the same again, go back, or stand at the end of the counter, and a bound may be as wide as the counter) | Nothing stops it; every hypothesis is `Inferred`, may open no alert, establishes no identity, stays under its kind's most and rests on exactly what its kind names, on firings in enough windows; only the ExpressLRS rule is a control link; what is paired was, by the times and bounds the hypothesis itself states, surely on air together for the time set; one emitter is said to have stayed on air once, and two receivers to have heard one transmitter once for the pair; what is followed is only added to; the same steps give the same hypotheses twice, with two receivers under each other's numbers, and a thousand seconds later |
| `iq_samples` | `capture-replay` and `iq-spectrum`: the bytes of a recording of complex samples in each of four formats (a set-up byte chooses the format, the sample rate, whether frames overlap, whether there is a window, and a start at the end of the time counter), through the transform into the pipeline | Nothing stops it. The report's books are right: whole samples and bytes left over add up to the bytes given, frames are what that many samples make and none is refused, only floating point has values that are no number, no more samples are at full scale than there are, each branch's mean is inside the format's range and the level no higher than both branches at full scale give. Cut into pieces any way, the events and the report are the same. With I and Q exchanged, the books are the same the other way round. A correction of nothing changes nothing; with the one the report works out, **every sample is the whole number nearest to what the check works out itself**, the two branches come out with the same power and nothing in common, and the events are those of a plain run over samples corrected outside the reader. Through `iq-spectrum` alone as 16-bit samples: a frame's time is the stated start plus its first sample's time into the recording and never before the frame before it, every level is between nothing and both branches at full scale in one bin, and zeros are flat |
| `emitter_area` | `emitter-position`: up to eight stations, a searched area and up to eight bursts. The arrivals are worked out by the check from a place it knows, with whole numbers: the distance rounded down and up, the time light or the slowest signal allowed takes for it, and the receiver's clock bound either side (or, on a flag, times from no place at all) | Nothing stops it. `pair`: the books add up; a group has at least two arrivals, one a station, each in no other group, and every two of them can be one burst by the rule as stated; a burst whose centres are stated no further apart than allowed is never split, into groups or into single arrivals. `locate`: fewer than three receivers give no area and say so, and only they; an area given lies in the searched area and clear of its edge, is no wider than the limit, was cut at least twice and no deeper than allowed, and has no more cells than there was room for; "too wide" is wider than the limit; if the emitter is in the searched area and height range the answer is never "inconsistent" and an area given holds it; with room for 64 cells in place of 16 the area is inside the first, or no place fits. The stations in the other order, and everything moved to another origin and a later time, give the same groups and areas |
| `update_store` | `sensor-update`: the life of one sensor unit. Images are offered, written, staged, kept, given up and damaged; the unit starts again and again; writes to its store of two copies are cut short at any byte; or the store is taken as the 48 bytes found | Nothing stops it. Nothing starts that the verifier refused, nothing below the floor, nothing older than an image that was kept; the floor the store shows never falls. An image on trial starts no more often than it was given starts; it is kept only after its handshake and its self-test, and the floor then rises to its counter; an offer is never taken into the kept slot, during a trial or below the floor; a trial that ends without a start says why. An image is started off trial only if it left the factory in its slot or was kept. The recovery image starts only when the kept image cannot run and the other cannot or was offered and never kept; what the store says of the other slot is what the unit knows of it. The store: a copy is whole only as the one form of its state; a whole write is what the store then holds, in the copy that did not hold the newest state, under the next number; after a write cut at any byte it holds the state before the write or the state being written; it takes no state it could not read back and none with a lower floor; this code's own writes never leave a contradiction or nothing to read. The same steps give the same life twice |
| `track_pair` | `track-check`: two position reports of one sender, some off the globe, the longest time between them and the caller's limits, in both units a place is carried in | Nothing stops it. There is a distance for two places on the globe and for no others, the same either way round and in either unit; a place is no distance from itself. The distance is never above a way between the two on the low sphere (along a meridian and then the parallel nearer a pole, or over either pole) and never above half the way round. On one meridian and on the equator it is the chord of the angle between them, within rounding of a lower bound of it and not above an upper one; on one meridian a place a step further away is no nearer. The verdict: none without two places on the globe and a time that can have passed; the speed is the distance less both errors over the time, rounded down; an implausible track when that is over the limit and only then; more time or more room for error never makes it faster |
| `clock_life` | `evidence-time`: one life of a sensor's clock in a world the check keeps and the clock is never told. Time passes on an oscillator that runs true, or as slow or as fast as the stated drift allows; readings come that are true to within what they state, that are not, that are not authenticated, that state no bound or name no source | Nothing stops it. While the drift is within what was stated and the last reading taken with a bound was true, the common time of every moment is inside its stamp's interval, timed exactly or early or late by what the caller says it may be, before the clock was set or after. A true reading and a clock whose bound holds are never found apart; a reading found apart is taken with a bound that holds what the clock said too. The bound only widens away from where the clock was set; nothing without a bound moves a clock that has one; a refused reading changes nothing. Order between two moments is said only where the bounds say it and is then the true order; two things that lasted overlapped for no less than is called certain and no more than is called possible. The time between two counts of one oscillator is their difference to within the drift over it. OP-04 is reported exactly when the clock is not synchronised or its bound is over the limit. The same steps give the same life twice |
| `airtime` | `slice-airtime`: one life of a receiver's slices in a world the check keeps and the tally is never told. Something is truly on air a thousandth of the time, a tenth, half or always; windows of 2 ms to a minute are measured and reported with their true share or less, some twice, some late, some overlapping, some from another boot; time passes unreported; the unit starts again | Nothing stops it. A slice's sum is never more than was truly on air from where the sum begins to the end of the last window counted, and that stretch is never longer than the hour; the same of every report that a sum is above. The sum is what a second count gives, kept window by window and not in parts of the hour. What is said of a slice changes only when it should: above when the sum passes the factor times one device's limit, no longer when it is back at or under the limit or the unit started again, each once. A reading of a span in no slice, of a window of no length or longer than a part, with a share above the whole, from an older boot, of a window that began before the last one ended or older than the hour counts for nothing; the counts are of what happened. The same steps give the same life twice |
| `airtime_meter` | `slice-airtime`'s meter: up to forty windows of 1 to 40 spectra the check makes, in four sets of bins (on the slices' edges, half a bin off, one bin in the widest slice and none in the others, edges on half hertz), with something on air in the lowest or the highest bin that lies wholly in a slice or in the bin below it, at the limit, a tenth of a decibel under it or far over; floors that move, frames the meter was not given, spectra of another length; the unit starts again; every reading goes to a tally | Nothing stops it. The share is never more than was truly on air in the slice, and is exactly the frames in which a bin wholly in the slice was at or above the limit, of the frames given, cut to a whole thousandth. The limit is the floor of the window before. There is no share before a first floor, when the floor moved, or when the frames were not the ones the detector counted. There is one reading for each slice that holds a whole bin, of the slice edge to edge, and the part the meter says it watches is those bins. The tally takes every reading as one of its slice, and its sum is the shares' and never more than was truly on air. The same bytes give the same life twice |
| `graph_ledger` | `rf-graph-cost`: up to 160 records of every kind by four writers, turned into graph writes and stored in tables of 16 or 64 places under four quotas and four windows, with sweeps, edges of two kinds between nodes that stand for what others hold, and time that stands still, passes, or reaches the window to the second | Nothing stops it. No writer holds more than its quota, and what a writer is said to hold is what a second account gives. A node lives only while an edge points at it and stays charged to the writer that brought it, with its first-seen time, until its last edge is gone. A refused write stores nothing and takes nothing; a stored one takes at most one edge, the writer's own at its quota and otherwise one of at least sixteen, and where every edge is in reach the least recently seen. A repeated edge changes its count and time and nothing else. A sweep takes every edge not seen for the window and no other. Every refusal has the reason stated for it. A record causes as many writes as stated, of the kinds stated. The same bytes give the same life twice |
| `band_lookup` | `band-plan`: up to 64 spans, from an edge of one band or a stated frequency to another, on it, a hertz off it or far off, one frequency, and centres and widths up to the highest 64 bits hold | Nothing stops it. `containing` gives every band that holds the whole span and no other, once each, the narrowest first, and ends. `meeting` gives every band the span reaches into, in the table's order, and `covering` every stated frequency in it, lowest first, also when the span's lower edge would lie below zero. A band that holds a span is one it meets. `slice-airtime`'s slices hold what their bands hold. A frequency printed in megahertz reads back as itself. The same bytes give the same answers twice |
| `node_exchange` | `node-exchange`: up to 256 steps in the life of two nodes over a link that loses, repeats, holds back and reorders frames and answers, with either node starting again, clocks off by as much as they say, and a peer that lies beside them | Nothing stops it. What is taken is what the first node measured under that number, and no number is taken twice. What is said to be missing never came and is no longer held. Once the link has been whole for a while everything held has arrived and every number is taken, set aside or missing. A peer that does not answer gets one frame a wait, and the waits double; one that answers is not kept waiting. An honest record is not set aside as from the future. A peer that lies moves only its own place, counts and allowance. Every verdict, count, answer and wait is the one a second account comes to. The same bytes give the same life twice |
| `heard_by_both` | `node-exchange`, module `together`: up to 64 windows of two nodes with two receivers each, on made-up air of which every 10 ms is known: spans that pause, windows of four lengths told in any order, frequencies measured a little or far apart, clocks off by as much as they say, shares on air rounded either way or not measured | Nothing stops it. What is said to have been surely on air at once was, for each pair of windows and for all that a proposal adds up, each moment counted once. A pair was never longer at once than the most that is said. The overlap of two windows is what the corners of its line give. A proposal is made once for a series, when the time and the pairs asked for are there and not before, and names the records and frequencies it rests on; it opens no alert, establishes no identity and claims no confidence. A record that comes after what it may have matched was let go is counted. A noise floor is no span. The same bytes give the same air twice |
| `peer_clock` | `node-exchange`, module `clocks`: up to 128 steps of two nodes whose oscillators change their rate as they like within what is stated, from the start of the count to late in it, over a link that keeps, loses and repeats questions and answers, with either node starting again | Nothing stops it. The place given to a record holds the moment it was measured, before an answer and long after, whatever the link did. An answer counts once and only to the question that waits. Honest answers are never said to disagree. A record of a life not measured has no place. Where an oscillator drifts more than stated or an answer was changed no place is promised to be true, and every answer, refusal, bound, place and count is still the one a second account comes to. The same bytes give the same link twice |
| `two_nodes` | `node-exchange`, module `node`: up to 96 steps of two whole nodes with two receivers each, on made-up air of which every 10 ms is known, with oscillators that drift as far as is stated, over a link that keeps, loses, repeats and reorders, with either node starting again knowing where it stood or not, one of them perhaps never told the time, beside a peer that lies | Nothing stops it. What a node says both heard for so long, both did. Every span taken comes to the end a second account gives it: told with a good place, told with a poor one when no answer can better it or room is needed, or counted as without a place; and every proposal is the one that account makes. Once the link is whole nothing waits, and each clock is measured to 10 µs. A question for a clock leaves when it is due and at no other time. A node that says it has nothing before a time has nothing before it and something then. A peer that lies changes nothing between the other two |
| `node_restarts` | `node-exchange`, module `station` with `life`, `held`, `kept` and `node` behind it: up to 128 steps of one life after another of a node with a store of two copies and eight places for the records it took, and a node that stays, over a link that keeps, loses, repeats and reorders: the power goes at any moment, between any two things the node was told to write, after any number of bytes of a write to a copy or to a place, and after a record was handed on and before its place is erased; a copy is lost to zeros, to ones or to one bit turned, both are lost, the other node starts again, and the two enrol each other anew while the node runs | Nothing stops it. No epoch is used twice between two enrolments. Nothing leaves before the epoch it is sent under is whole in both copies. An acknowledgement leaves only when what it speaks for is held for good and its place is whole in the store, ahead of anything else, and never for an enrolment that is gone. A peer enrolled anew after the node has spoken gets the next epoch, and only then. No record that is held is taken again. Between two records held in a row the later says exactly how many are missing; the first of a new life of the other node says that it is one, and counts its own numbers before it and of the lives before no more than a datagram showed. A cut write to the store leaves the state before it or the new one, and a write that was not asked for counts for nothing. The node names one thing to write at a time, and another counts for nothing: no copy of the store is written while a record that was taken is in no place, before a place is marked for another enrolment, or while a place waits to be erased; while a record is in no place no second one is taken; with a place free and nothing waiting, a record is never turned away. A place is written only when erased; a cut write there leaves nothing or the record; every record kept is read again at each start as it was taken. What the places say to be held is what was kept since the peer was enrolled, and a mark is the next thing written exactly when such records are in a place, and is not written once they have gone. A record leaves in the order it was kept, exactly when both copies stand past it or it is of an enrolment before, and when it has to stay the write that lets it go is asked for; it is handed on twice only where the power went before its place was erased, and in the end every record kept was handed on. With both copies lost the node knows it, and begins anew only over two erased copies. Once the link is whole and the power stays, nothing waits and the newest record has arrived |
| `station_peers` | `node-exchange`, module `station` with `held`, `kept` and `life` behind it: up to 128 steps of one node with a store of two copies and six places, and three peers that are enrolled, withdrawn and enrolled anew while their records go into the same places. The power goes at any moment and after any number of bytes of a write; a place or an erasure does not read back; one copy is lost, or both | Nothing stops it. The node names one thing to write at a time, whoever the peers are, and a copy of the store names exactly the peers that are enrolled. **Who the peers are is in both copies before a record is taken.** A mark is the next thing written exactly when the peer whose place changes hands has records held, for that peer and no other. No record that was kept is taken again, and what the places say at a start to be held of each peer is what was kept of it. **An answer leaves for a peer only when the store holds that peer's place** and the record it speaks for is in a place, and on it the peer lets go of nothing the node does not hold. Records leave in the order they were kept, over all peers, twice only where the power went before a place was erased. A change of hands the power took is done again at the next start. In the end every record arrives, no answer waits, and both copies name the peers that are enrolled |
| `channel_occupancy` | `channel-occupancy`: up to 256 steps of a radio that goes round the sixteen 802.15.4 channels at 2.4 GHz and says what energy it measured on each, with dwells of every length, readings whose own figures do not fit each other, readings out of order and at the end of the clock, and the meter asked to close a window at any time, beside a second account of each window worked out from the readings | Nothing stops it. **Every reading is counted, or refused for the first reason that applies**, and the books say which; one that is refused changes nothing else. A window closes exactly when its length has passed. **Every microsecond listened and every sample lies in exactly one window**, and the channels of a window were listened to for no more than the window. A channel has figures exactly when it was heard enough, and is never said to be empty otherwise. The share is of the samples at or above the level, cut down; the mean lies between the lowest and the highest; **a floor is given only where some sample was below the level**. Each figure is an observation the node's record layout takes and gives back, and none is said to single out a device |
| `channel_change` | `channel_occupancy::change`, and `sensor_detect::occupancy` beside it: up to 256 shares of the sixteen channels, a window each, with shares on and beside the two set shares, gaps of every length, restarts of whatever measures, shares of the boot before, shares that do not fit and windows of every length up to the end of the clock, beside a second account read back from the list of shares that were used | Nothing stops it. **Every share is used, or refused for the first reason that applies**, and one that is refused changes nothing known of any channel. A share changes what is known of its own channel only. **A change is said exactly when the shares show it**: the ones of the channel that showed the same, each no further from the next than the gap and in one boot, reach back further than the set time, and the channel stood as the other. It is said at the first share that makes the stretch long enough, with the start of the stretch. **A channel's first stretch is not a change**, and after it the two changes take turns. How long after is given only within one boot. **The watch for any band says the same**, handed each share as the aggregate a unit would send: the same changes, counts and knowledge of each band, and nothing for a band it does not follow |
| `tracks_several` | `track_check::several`: up to 256 position reports of sixteen senders into a table of six places, near and far, at once and up to ten minutes apart, some off the globe or out of order, under each choice of speed, allowances, time to forget and time that counts as together | Every report is ruled on, or refused for the first reason that applies and then changes nothing. A sender's first report, and its first after it was wiped, is no track; every other is the pair's own verdict against the sender's last, to the tenth of a knot. A sender not heard for longer than the set time is wiped, and with no place free the one heard longest ago. **The count with an implausible step is of the senders held whose latest such step was within the set time; it is never more than had one in that time, and exactly that many while no sender was wiped.** The books say what every report came to and who was wiped |
| `aircraft_samples` | `adsb-decoder`, module `pulses`: samples at 1090 MHz at one to four samples a half microsecond, either any at all or up to sixteen frames the check puts on air with a strength, a carrier that turns, a start between two samples and noise beside them (at most 4096 samples) | The same frames come out however the samples are cut; the frames, where each starts and how many places were tried are those of a second account that makes every sum anew at every start; frames on air with nothing else are all read, in order, and nothing more |
| `ship_samples` | `ais-decoder`, module `signal`: samples of one ship channel at 4, 5, 8 or 10 samples a bit, either any at all or up to eight messages the check puts on air with a strength, a carrier up to 1500 Hz off and noise beside them (at most 4096 samples) | The same messages come out however the samples are cut; the messages, where each ends and how many stretches were tried are those of a second account that makes every average anew and looks for the flags in the bits of each place and offset by themselves; a report is the one a line of text with the same bits gives; messages on air with nothing else are all read, once each, in order |
| `channel_cut` | `iq-spectrum`, module `channel`: up to 2000 samples of a band, a channel in it at any place, averages of 1, 5, 24 or 64 samples, output rates and gains that work and some that do not | A set-up is refused exactly when it cannot work; the same channel comes out however the samples are cut, one sample for as many as the rates say; nothing comes out higher than it went in, but for the gain; at a quarter of the sample rate, a half and nought every sample is that of a second account that makes every average anew, to a count |
| `droneid_levels` | `dji-droneid-signal`, module `code`: 7200 levels, either any at all or those of a frame the check codes itself, some of them taken away or turned over | Nothing stops it; a frame that comes out has the 24-bit check a second account works out and is not all noughts; a frame the check coded comes back, in the first round if nothing was done to it and in some round with up to 2040 levels taken away and 1002 turned over; the same levels again give the same |
| `droneid_samples` | `dji-droneid-signal`, module `burst`: up to 12,000 samples at 15.36 million a second, either any at all or a burst of eight or nine symbols the check puts on air, up to 178 kHz off, with noise beside it | The same frames come out however the samples are cut; a frame that comes out has the check; one burst on air is read once, wherever it begins, with where it began right to 24 samples and how far off it was to 400 Hz, or 2 kHz with the most noise |
| `navigation_health` | `navigation-health`: the serial line of a navigation module, up to 64 steps of an M8's and an F10's messages, text, broken frames, beginnings with nothing behind them and clocks that go back | The same frames come out however the line is cut, and they are those a second account finds in the whole line; a report is refused exactly when its length, version or gain does not fit; every field is what a second reading gives; what is said, when and since when is what a second account says that looks at all reports anew each time |

Every record made along the way is also checked against the evidence rules: an Observation
of low confidence, never marked verified, never an identity, never an alert on its own, and
free of personal data after `minimised()`.

## Two ways it runs

- **In this workspace's tests** (`tests/checks.rs`, so on every change to `os/rf`): every
  seed through every check, 500 000 mutations of the seeds per check, the same number of
  mutations that pile up on one another, and random bytes. The generator has a fixed seed,
  so a failure repeats. This is not coverage-guided. `burst_list` costs far more a run
  than a parser's check and gets a fiftieth of those numbers; `spectra`, which runs some
  thousand frames four times over, a two-hundredth; `correlate` a twentieth; `iq_samples`,
  which replays a recording six times, a fiftieth, and so does `emitter_area`, which
  locates every burst and every group twice, three times over, `clock_life`, which
  stamps every kept moment twelve ways and compares every pair at each step,
  `airtime`, which counts three slices a second way after every step, and
  `airtime_meter`, which makes up to 1 600 spectra; a hundredth for `graph_ledger`, which
  compares every edge held with every one before after each write; a twentieth for
  `band_lookup`, for `update_store`, which reads its store several times a step, and for
  `node_exchange`, which lives each life twice; a fiftieth for `heard_by_both`, which holds
  each window to every one kept of the other node, a tenth for `peer_clock`, a
  two-hundredth for `two_nodes`, which lives up to 80 seconds of two nodes twice, and a
  fiftieth each for `node_restarts` and `station_peers`, which read their store at every
  start.
- **With libFuzzer** (`tools/fuzz/heqk-rf`, one target per check, run by
  `tools/fuzz/run.sh` beside the kernel's targets), which is coverage-guided.

```
cargo test -p rf-fuzz --release                        # the fixed-seed run
cargo run -p rf-fuzz --example seeds -- <directory>    # write the seed corpus
```

## The seed corpus

853 inputs, written by `examples/seeds.rs` and never stored in the repository:
the fixed replay sequence of `rid-ingest`, whole and in parts, with clocks that jump and go
back; every layer found inside it (events, advertisements, elements, payloads, single
messages); a message pack with one message of every kind and a two-page authentication
set, alone and in each transport's wrapping; eight DJI DroneID frames,
of them one with a serial number that cannot be printed, that one without its CRC, one
with a bit changed, and two at
and one unit past the edge of the globe; ten sequences of scan passes (senders that
stay, arrive, leave, are replaced or change address every pass, a pass given up, senders
with no address to count, a pass that ends before it began); twelve sequences of a sensor
unit's records (one of them lists of bursts a table takes and lists it refuses, one
readings of a noise floor it takes and refuses, one spans that stay on air it takes and
refuses) and ten of
a node's commands; and twelve sequences of records for the path to the detectors (a hopping
link, the same link in another arrival order, the same link sent as three lists with one
late, a list that reaches over three windows, bursts that arrive late, a restart, a unit
whose clock was never set, a link whose records do not all arrive and whose unit counts
what it dropped, a band's noise floor that leaves its range and returns, a carrier and
an emitter with a period reported as spans with one window missing and one late, broadcasts of
both protocols, and times at the end of the clock's range); and nine inputs of lines from a
receiver of ships' position broadcasts (a large vessel's report and a small craft's, one
that says it has no position, one past the pole, another message type, a report split over
two lines, one too short, a wrong checksum, and three lines of one sender with a jump);
and sixteen inputs of frames as aircraft broadcast them (an even and an odd position report
of one place, north, south and beyond 87°; a pair and then another three kilometres on, and
another far off; a pair across a change in the number of longitude zones; a height from a
navigation receiver; velocity over the ground, with full fields, and through the air;
another message; format 18 read and not read; another format; a wrong parity; half a
frame); and twelve lists of bursts (a made-up link on a 2.4 GHz plan; the link with a
train on one frequency beside it, the train's burst first where the two start together
and the link's first; two links; a hopper that stays on one channel for a while; a train
in step with a hopper and one exactly between its packets; traffic with no timing; the
link at the end of the time counter; more bursts than the sorter examines; hoppers in two
bands; a slow hopper in coarse time). A test pins what the sorter and the rules make of
each, under both set-ups. And eighteen runs of spectra (nothing on air; a made-up link on
the 2.4 GHz plan and one on the 868 MHz plan; a carrier; an emitter that switches on and
off; a hopper beside a carrier; a floor that leaves its calibrated range and one that
stays in it; the link with a frame time given twice, with a gap of 300 ms, with a clock
that steps back between packets and inside them, at the end of the time counter, and with
gaps there; more bursts than a window holds; four carriers, one against the band's edge;
an emitter under every threshold; and one input a fuzzer made of the others). A test pins
what the pipeline makes of each. And twenty-four runs of the correlator (one link; a link
with a broadcast, with none, with a second broadcast after the first has stopped, and
with frames that are no broadcast; a hopper of unknown protocol beside a broadcast; one
link at two receivers and at three, with times good to 2 ms and to 5 s, with two firings
in a window, with another packet interval, stopping and returning at both and at one; a
link beside a steady and a periodic emitter, the node's own and another receiver's, seen
to come on air and not; two links and one broadcast; a clock set back; a far-off time
too uncertain to say that anything stopped; more settings than the table holds; and
bounds as wide as the time counter at its end). A test pins what the correlator makes of
each, to the last field of every hypothesis. And nineteen recordings of samples (none;
less than a frame; noise; one tone in each of the four formats; the tone in bursts, with
frames that overlap, with no window, at the slowest rate, and said to begin at the end of
the time counter; nothing but zeros; both branches at the end of their range throughout;
floating point that is no number, infinite, far out of range and too small to count; a
file that ends inside a sample; and a receiver with one branch at half the gain of the
other and an offset). A test pins each one's report and events. And thirty-seven scenes
for the position arithmetic (three, four and eight stations round one emitter; two
stations, and four of which two heard it; clocks that are exact, good to a microsecond
and to 100 µs, and exact at every other station only; an area wider than the limit, and
one long one way that is within the limit and over it; an emitter outside the searched
area, at its north edge and above the height range; stations above the height range,
and two at unlike heights with the emitter on the line through both; a signal as slow
as allowed, and slowness allowed and not used; antennas off their stated places by all
they may be, and not, and off along the line to the emitter; two bursts apart in time,
at once on one channel and at once on two; receivers that state one burst's centre
apart, where that is allowed and where it is not, and no difference allowed where none
is stated; times that come from no place, cut and not cut; an area not cut at all and
one cut as deep as may be; an area that is not square, with small cells and with cells
of 100 m; a bench in millimetres and a region in hundreds of metres; and eight bursts
each heard by some of eight stations). A test pins what became of the arrivals and what
each burst's own arrivals gave. And forty-nine lives of a sensor unit for the update
rules and their store (as it left the factory; an update kept, never confirmed, failing
its self-test, with a handshake and no self-test; an offer during a trial, an older
image after one was kept, two updates one after the other; an image the verifier
refuses and one older than it says; the kept image damaged, the trial image damaged,
the kept image damaged during a trial, after a trial was given up and beside an image
never staged; every kind of
write cut short at every field of a copy; a store three writes from spent; and stores
as found: zeros, erased, one whole copy, a trial, numbers that are not neighbours, a
newer copy with the lower floor, a floor above every image, a bit changed, eight copies
with a right checksum that are not the one form of any state, three copies written out
byte by byte from the layout and not by the crate, a second copy of the factory's image
with the first damaged, and a store written for the first time). A test pins each life's starts, images, writes and floor. Twenty-two lives of a
clock for `clock_life` (never set; set once and left for a year; a reading early and one
late by all it states; events dated back from when the clock was set; set again and
narrower; a reading no better, refused; an estimate with no bound and then one with; a
true clock and an untrue reading found apart, and the other way round; an untrue reading
taken unnoticed, and found by the next true one; too large a step, and no step allowed;
the most and the least drift a configuration may state; five microseconds after the
epoch and up to the last time there is; a reading that states almost no bound and one
that states none; the limit passed, and a bound of exactly the limit). A test pins what became of each life's readings and
the clock's state and bound at its end. And eighteen lives of a receiver's slices for
`airtime` (a thousandth of the time on air for 70 minutes, never above; always on air,
above after one window; above until the hour has passed, and until the unit starts
again; two spans of one window counted once; a window that began inside the last; a
reading from the boot before; readings that count for nothing; windows reported late,
within the hour and beyond it; nine times the limit of the widest slice; half on air in
long stretches with shares cut to whole per cents; the time of another boot; three
slices at once; windows twenty minutes apart; windows that are not whole milliseconds;
a sum that comes back to exactly the limit; a sum between the limit and twice the limit
when twice is what is reported). A test pins the windows counted, the
readings dropped, the changes said and each slice's sum. And twenty-one lives of a meter
for `airtime_meter` (no share before a floor; on air in the lowest and in the highest bin
of each slice; at the limit and a tenth of a decibel under it; the bin below a slice,
which reaches over its edge or ends on it; a floor that moved, dropped, rose, and one as
high as a level goes; frames that are not the ones counted; spectra of another length in
between; a threshold nothing reaches, one only the loudest reaches, and the floor itself;
one bin in the widest slice and none in the others; edges on half hertz; one frame in
three and one in forty; windows of one frame; a minute between windows and a unit that
starts again). A test pins the windows that gave a share, those that gave none and why,
the frames counted, the frames truly on air, and what a tally holds at the end. And
twenty-two lives of the graph model's ledger for `graph_ledger` (a node for every window,
or one standing edge; every kind of record; a record again a second before the window
ends and when it has passed; a sweep a second early and in time; a writer at its node
quota; at its edge quota, with an edge of its own in reach and with none; two full sets
that lose the oldest edge, inside the window and past it; an edge that goes and is the
last at a node the write needs; no place for two nodes, or for one; a full node table;
an edge from a node to itself; two kinds of edge between the same nodes; a node that
outlives the edge that brought it; a window of a second; four writers at once, crowded
and with room). A test pins the writes stored, seen and refused, the edges that went and
why, and what is held at the end. And fourteen lists of spans for `band_lookup` (a band
edge to edge, a hertz over either edge and a hertz inside both; one frequency on each
edge; a stated frequency by itself, and as either edge of a span; far under and far over;
every band by itself; spans cut at zero; half of everything there is; the highest and
the lowest centres). A test pins how many bands and frequencies each came to. And
thirty lives of two nodes for `node_exchange` (each kind of record; frames and
answers lost, repeated and out of order; a break longer and one shorter than the buffer
holds; the waits; a record overwritten on its way; either node starting again, knowing
where it stood or not; times as far off as they may be and further; a peer over its rate;
lies, a bit turned in each field, a source of time turned to none, and another's record
through the wrong channel). A test pins what became of the records of each. And twenty-nine runs of two nodes' windows for
`heard_by_both` (one emitter both hear, told turn by turn or one node after the other;
clocks a tenth of a second off and clocks too far off; windows of unlike length; an
emitter on for all, nine tenths, seven tenths, half and none of the time; a share not
measured; frequencies a little apart, just under half apart, and half apart; two spans
side by side; two receivers at each node; a silence longer and one shorter than the gap;
a node whose measured frequencies slip; more windows and more series than are kept). A
test pins the pairs, the proposals and what was let go in each. And twenty-three runs of
two clocks for `peer_clock` (one question; a record from before the answer; clocks that run
apart for an hour and for a day; either direction held up; an answer kept by the peer; a
poor answer before a good one and after it; an answer twice, late, or from a life before;
either node starting again; a record from before this node began; clocks late in their
count; oscillators worse than stated; a bit turned in each byte of an answer). A test pins
the answers used and refused and how often a record had a place. And twenty-seven lives of
two whole nodes for `two_nodes` (one emitter both hear; a node never told the time; little
room; a break in the link, and one longer than there is room for; records before the clock
is known; a poor answer with spans that wait, two poor answers with no room, and spans that
come after a good answer; everything twice and out of order; either node starting again,
with records on their way, forgetting everything, or after questions that were lost; an
answer that comes again; an emitter one hears and one does not, on half the time out of
step, on nine tenths of it; two frequencies and unlike ones; a silence; a noise floor; a
peer that says it heard it too, floods, or speaks for another; a long silence of the
other). A test pins what each node measured, took, placed and proposed. And sixty-four lives of a
node that loses its power for `node_restarts` (it takes and keeps; an answer that waits for
the store; the power gone with a record in no place, and after the record and before its
place; a write cut at its start, in its middle and before its last byte; a start cut in
its first write and in its second; lives that never get to speak; records overwritten
while the power was off; a count of missing records, and the mark of a peer that started
again, that outlast the power, and the same without the place kept; one copy lost to
zeros, to ones, the newer one, and a write cut over a turned bit; both copies lost, at
once and one after the other; everything twice and out of order; the link down through
three lives; the other node starting again, with the power gone before its first record,
while the power is off, and with the place of its new life not kept; the two enrolled
anew before the node spoke and after, with an answer held, twice, with a write cut, and
with the power gone before the enrolment was kept and after one write of it; one record
kept after the place the store has; an enrolment anew when nothing had left but an answer;
a record cut in its place, in its middle, before its last byte and before its first; a
record handed on once both copies stand past it, and one that stays while the older copy
stands at it; the power gone after a record was handed on and before its place was
erased, and a copy lost besides; no place left; an enrolment anew with every place
taken, and one with records held when the power goes; both copies lost with records
held; either copy lost after records were handed on; one thing written and the power
gone before the next: a record in its place before any copy, an enrolment anew before its
mark and after it, and a mark cut in its place; a mark whose record went before it was
written; a life that lets go before it has written a copy; a record, a mark and an
erasure that do not read back; newer records in lower places when the power goes; a mark
in a lower place than the records it sets apart, with the power gone after one erasure; an
enrolment anew while a record is in no place). A test pins
the lives, the enrolments, the writes, the records, the answers and the places of each, and that the
lives named for something owed began owing it. And forty-four lives of a node with three
peers for `station_peers` (three peers taking turns; one enrolled of three; a peer
enrolled after the start, and a record handed in while one copy names it; an enrolment
that changes nothing; a place that changes hands with records held, a peer withdrawn
with records held, withdrawn and enrolled again, and two places changing hands with
records between; the power gone before an enrolment was kept, with it in one copy, and
with that copy or the other lost; a withdrawal the power took; a copy cut after a change
of hands; a mark cut in its place, before its last byte, and one that does not read
back; a record that does not read back, is cut in its place, or is in no place when the
power goes; more records than places, and a change of hands with every place taken;
records of three peers handed on, with the power gone before a place was erased, with an
erasure cut or leaving a bit; the oldest that has to stay; a mark that is the oldest
entry; both copies lost with records of three peers, and with one of them withdrawn; one
copy lost; a peer starting again, with the power on and off; records out of order from
two peers; an answer that waits though the store stands further on with another peer,
and one that waits for a peer that is withdrawn; three lives with a change of hands in
each; every place spent and erased again). A test pins the lives, the changes of hands,
the marks, the records, the places and the answers of each. And thirty-four runs of
readings for `channel_occupancy` (rounds of the sixteen channels with one busy a
quarter of the time and one all of it; a channel heard too little, by time and by
samples; a window closed by the next reading, when asked, after a long silence, and
three in a row; a dwell that runs past the end; one channel for the whole window, and
three that share it; each refusal alone, and readings with two things wrong; readings
named as not fitting that fit; a reading that ends after the clock, and a window at the
end of it; refused readings between good ones; levels near the level and far from it; a
level of nothing; dwells of one sample and of the most there are; shares that do not
divide; dwells too short to count). A test pins what was counted and refused, how each
window closed, and how many channels had figures, a floor, or too little. And thirty-four
runs of shares for `channel_change` (a channel quiet and then occupied; one first seen
occupied; three changes in a row; a stretch of exactly the time; a share between the two,
a quiet one and an occupied one that each end a stretch; a gap that is passed over, one
too long, and a long silence; a restart in a stretch, and a change across one; shares of
the boot before, in order and not; each refusal alone, and shares with two things wrong;
refused shares in a stretch; all sixteen channels at once; two channels taking turns;
windows of a quarter second, of four seconds and of the longest there is; no time to
wait, no gap allowed, the two shares one apart, the whole or nothing, any sample; long
times; the end of the clock; shares by the byte). A test pins what was used and refused
and what was said. And thirty lives of several senders for `tracks_several` (a ship under
way; two steps in ten seconds under the limit and three over it; one jump, and on from
there; a jump and back; three of five jumping within a minute; jumps more than a minute
apart, and exactly a minute; all six places jumping at one moment; a seventh sender; a
sender that jumped and was given up; sixteen senders in six places; forgetting after
exactly the time and after one millisecond more; two reports at one moment; each
refusal alone, both at once, and refused reports between the two of a jump; the date
line and both poles; any movement too fast, and an airliner; the allowances on and off;
forgetting at once, never, and together only at the same moment). A test pins what each
came to, who was wiped and the most counted together. And nineteen stretches of samples
for `aircraft_samples` (a frame at one and at four samples a half microsecond; frames one
right after another; samples that begin inside a pulse, and in its middle; two frames on
top of each other, alike and one far weaker; a parity that does not hold; little noise,
more, and too much; noise alone, nothing, and the end of the range; four pulses with no
frame behind them; one sample short; a bit whose halves are equal; a frame that begins in
the empty last half of another). A test pins the places tried and the frames read of
each. And eighteen for `ship_samples` (a message at four and at ten samples a bit; three,
strong and weak; carriers as far off as they go; one flag between two messages, and none
before one; a wrong check sequence; a byte too long; a message full of ones, stuffed and
not; five ones before the flag; another type; little noise, more, and too much; noise
alone, nothing, and the end of the range). A test pins the stretches tried and the
messages read of each. And fourteen for `channel_cut` (a steady value; a carrier in its
channel, looked for on the other side, beside a channel, and near its middle; noise with
each average; the end of the range; raised past the edge; a gain refused; fewer samples
than one that goes out). A test pins what came out of each. Twelve are for `droneid_levels`
(a frame as coded, at the lowest and the highest level; levels taken away, turned
over, both, and too many; a frame of noughts and one of ones; any levels, the ends of the range, none) and thirteen
for `droneid_samples` (a burst of nine symbols and one of eight from the first sample; as
far off as it goes to either side, and half a carrier off; little noise, more, and too
much; a burst of noughts; noise alone, any samples, the end of the range, nothing). A test
pins the rounds of each, and the places, bursts and frames. And twenty-four pairs
of position reports for the track check (the same place; six degrees along the equator
and three along a meridian; pole to pole, half way round the equator and the other side
of the earth; across the date line, on the equator and off it, and across the prime
meridian; round a pole; from the equator to 60° north half way round; a place off the
globe to the north and one to the east; no time, the longest time and one millisecond;
a ship under way, one that jumps and one that takes a day over the same jump; an
airliner and one that jumps; and an error larger than the distance). A test pins each
pair's distance and verdict.

**Every seed is made up**, from the layouts the parsers read. None is a recording of a real
controller, chip, aircraft, receiver or vessel.

## What it found

Four defects, each fixed in the same change as the check that found it, with a test in
the crate concerned. Two on the first run of the fixed-seed tests:

- `dji-droneid-decoder` took 90 and 180 degrees in the frame's unit rounded **up** as its
  limits, so one value past each came out as a position at 90.0000042 or 180.0000027
  degrees. Found by the seed built for that edge. The limits are now rounded down.
- `rf-evidence` read a payload with two values of one kind (two identifiers, two positions)
  differently by where it arrived: the first value if it was a transmitter's first payload,
  the last if it was a later one. So a track's identifier could change between a
  transmitter's first and second frame with nothing new sent. Found by mutation. Both
  paths now take the first.

Two when `spectra` was added (2026-12-28):

- `spectrum-ingest` and `burst-extract` did plain arithmetic on frame times: a window's
  end as "the last frame's time and one frame", a burst's length as "its last frame's
  time less its first". A frame stamped at the end of the time counter, or stamped
  earlier than the first frame of a burst it belongs to, overflowed, which stops a build
  that checks arithmetic and gives a wrong length in one that does not. Found by the
  seeds built for those two cases, in a debug build. The arithmetic now stops at the
  ends of the range, and both crates say how a frame's time is taken.
- `steady-detector`, `spectrum-ingest` and `burst-extract` rounded a mean of levels
  toward zero. Levels are on "any fixed reference", and a mean rounded toward zero comes
  out a tenth of a decibel higher below the reference's zero than above it: a span's
  level over the floor differed by 0.2 dB between one reference and another 40 dB
  from it. Found by mutation, by the property that 40 dB more on every level changes no
  event. Means are now rounded down on either side. No result on levels above zero
  changes, which is every level `iq-spectrum` gives.

## What was run, and what that shows

On 2026-12-25, on the fixed code, each libFuzzer target ran for 300 s from the seed corpus:

```
rid_message:  Done 106266164 runs in 301 second(s)   cov 194 -> 350   0 crashes
rid_framing:  Done 129787714 runs in 301 second(s)   cov 222 -> 347   0 crashes
rid_ingest:   Done  41639396 runs in 301 second(s)   cov 314 -> 653   0 crashes
dji_droneid:  Done 260118616 runs in 301 second(s)   cov  77 -> 152   0 crashes
```

`radio_environment` was added later the same day and run the same way, on its own, while
other builds used the machine:

```
radio_environment:  Done 22916907 runs in 301 second(s)   cov 121 -> 139   0 crashes
```

Those runs were on a development machine (aarch64 macOS, stable Rust with
`RUSTC_BOOTSTRAP=1`), **without the address sanitizer**, which that toolchain does not
carry. These crates forbid `unsafe`, and the build keeps overflow and bounds checks, so a
bad index or an overflow still stops the run. `tools/fuzz/run.sh` itself, with the nightly
toolchain and the sanitizer as CI runs it, was not run here.

CI then ran the first four targets that way, 60 s each, with the sanitizer (job "heqk
parser fuzzing", Actions run 51769150230, 2026-12-25): 2 221 903, 2 736 325, 1 555 785
and 6 031 577 runs in the order above, no crash. `radio_environment` ran in CI the same way
later that day (Actions run 51815685187): 944 309 runs, no crash.

`sensor_ingest` was added on 2026-12-26 and run on the development machine as above, 300 s
from its nine seeds, without the sanitizer, while other builds used the machine:

```
sensor_ingest:  Done 38853048 runs in 301 second(s)   cov 154 -> 245   0 crashes
```

CI then ran it as `tools/fuzz/run.sh` does, 60 s with the sanitizer (Actions run 51906784067,
2026-12-26): 1 073 228 runs, no crash.

`sensor_command` was added later on 2026-12-26 and run on the development machine the same
way, 300 s from its ten seeds, without the sanitizer, while other builds used the machine:

```
sensor_command:  Done 25983220 runs in 301 second(s)   cov 124 -> 169   0 crashes
```

CI then ran it the same way as the others, 60 s with the sanitizer (Actions run 51979383566,
2026-12-26): 1 830 819 runs, no crash.

`sensor_detect` was added after that on 2026-12-26 and run on the development machine the
same way, 300 s from its seven seeds, without the sanitizer, while other builds used the
machine:

```
sensor_detect:  Done 41192179 runs in 301 second(s)   cov 362 -> 713   0 crashes
```

CI then ran it the same way, 60 s with the sanitizer (Actions run 52002285996, 2026-12-26):
1 610 361 runs, no crash.

On 2026-12-27 the check gained what must hold for records that did not arrive (numbers
passed over, and a unit's count of dropped observations) and an eighth seed, and was run
again on the development machine, 300 s, without the sanitizer:

```
sensor_detect:  Done 53485479 runs in 301 second(s)   cov 413 -> 787   0 crashes
```

Later that day the record layout gained a list of bursts, the reader and the path with it,
and both targets got seeds for it. Both were run again the same way, while other builds
used the machine:

```
sensor_ingest:  Done 39846467 runs in 301 second(s)   cov 172 -> 256   0 crashes
sensor_detect:  Done 15743949 runs in 301 second(s)   cov 433 -> 824   0 crashes
```

Later still that day the layout gained an observation for a band's noise floor, and the
`sensor_detect` check a watch that is fed every floor the path passes on and is held to
what it may say. Each target got one seed more. Both were run again the same way, while
other builds used the machine:

```
sensor_ingest:  Done 41426035 runs in 301 second(s)   cov 181 -> 270   0 crashes
sensor_detect:  Done 23915657 runs in 301 second(s)   cov 479 -> 881   0 crashes
```

Last that day the layout gained an observation for a span that stays on air, and the
`sensor_detect` check what must hold of a span the path passes on and of the two rules
for what stays on air. Each target got one seed more. Both were run again the same way:

```
sensor_ingest:  Done 37193596 runs in 301 second(s)   cov 197 -> 296   0 crashes
sensor_detect:  Done 37958496 runs in 301 second(s)   cov 600 -> 1129   0 crashes
```

None of the four versions of 2026-12-27 has run in CI: the fuzz job starts on changes
under `tools/fuzz/` and the kernel, and these touched neither.

`ais_line` was added on 2026-12-27 with nine seeds (lines built here from the layout, no
recording) and run on the development machine as above, 300 s, without the sanitizer,
under a memory limit of 2048 MB:

```
ais_line:  Done 28382950 runs in 301 second(s)   cov 96 -> 190   0 crashes
```

It has not run in CI.

`adsb_frame` was added later on 2026-12-27 with sixteen seeds (frames built here from the
layout, no recording) and run the same way, 300 s, without the sanitizer, under a memory
limit of 2048 MB:

```
adsb_frame:  Done 18359419 runs in 301 second(s)   cov 118 -> 163   0 crashes
```

It has not run in CI either.

`burst_list` was added on 2026-12-28 with twelve seeds (lists built here, no recording)
and run the same way, 300 s, without the sanitizer, under a memory limit of 2048 MB:

```
burst_list:  Done 101441 runs in 301 second(s)   cov 287 -> 362   0 crashes
```

A run sorts a list six times and puts every group before the rules, so it is hundreds of
times slower than a parser's. It has not run in CI.

`spectra` was added later on 2026-12-28 with seventeen seeds and run the same way. The
first run stopped within seconds, on a property of the check that was wrong and not on
the code: it held a reception event to the times of its window where a frame's time had
gone back. The property now applies while no time goes back, the input became an
eighteenth seed, and the run was made again, 300 s, without the sanitizer, under a memory
limit of 2048 MB:

```
spectra:  Done 77483 runs in 301 second(s)   cov 723 -> 756   0 crashes
```

A run feeds up to 3 000 frames of 64 levels four times. It has not run in CI.

`correlate` was added later the same day with twenty-four seeds. It found no defect in
`rf-correlate`. One property of the check was wrong and was caught by this crate's own
tests before any fuzzer ran: that a transmitter's frames, while followed, keep their
first sighting, which fails when the frames stop and begin again under the same handle
within one step. It now applies to the firings of a rule only. Run by hand, 300 s,
without the sanitizer, under a memory limit of 2048 MB, from the corpus an earlier run
of 3,876,441 inputs had left:

```
correlate:  Done 2547393 runs in 301 second(s)   cov 556 -> 556   0 crashes
```

It has not run in CI.

### What the `correlate` check stops

32 faults were put into `rf-correlate`, one at a time: arithmetic on times and bounds
that no longer stops at the ends of the range, a bound left out, a condition for a
hypothesis dropped, a pair proposed twice or with itself, a receiver's number or the
clock's origin made to matter. This crate's tests were run on each, after they were seen
to pass with no fault put in:

| | Faults |
|---|---|
| A test of this crate failed | 32 |
| of those, a stated property failed (on seeds, on mutations or on random bytes) | 24 |
| of those, only the test that pins the twenty-four seeds | 8 |

The first run caught 29. The three it missed each named a scene the seeds lacked (a
clock set back by more than a window, a far-off time too uncertain to say that anything
stopped, one of two receivers stopping and returning), and a property the check lacked
(what is followed is only added to); those were added. The eight that only the pinned
seeds stop change which hypothesis is formed or with what confidence, not whether it is
well formed: as with `burst_list`, the properties do not say which answer is right.

`iq_samples` was added after that, with nineteen seeds. Its fixed-seed run found a
defect in `iq-spectrum` before any fuzzer ran: the time of a frame was the stated start
plus the time into the stream, added without a bound, so a stream said to begin within
its own length of the end of the 64-bit counter stopped a build with overflow checks and
gave wrapped times, early in 1970, in one without. Nothing the workspace builds states
such a start; `capture-replay` takes it from whoever describes a recording. The time is
now held at the end of the counter, and `iq-spectrum` has a test for it. Run by hand,
300 s, without the sanitizer, under a memory limit of 2048 MB:

```
iq_samples:  Done 571785 runs in 301 second(s)   cov 571 -> 656   0 crashes
```

It has not run in CI.

### What the `iq_samples` check stops

36 faults were put into `iq-spectrum` and `capture-replay`, one at a time: a sample
read with the wrong sign, byte order or scale; a value that is no number taken as one;
a sample split between two pieces lost; a frame cut or timed wrongly; the spectrum
turned round or its halves not exchanged; a sum, a count or a figure of the report
changed. (A 37th changed nothing that can be observed and was left out.) This crate's
tests were run on each, after they were seen to pass with no fault put in:

| | Faults |
|---|---|
| A test of this crate failed | 35 |
| of those, a stated property failed (on seeds, on mutations or on random bytes) | 22 |
| of those, only the test that pins the nineteen seeds | 13 |
| Nothing here failed | 1 |

The first run stopped 33 of 37. Two of those it missed turned the spectrum round: no
seed led to an event that carries a frequency, because a recording of four thousand
bytes was shorter than one window of the steady detector. The check now runs that
detector on windows of 16 frames, and states that a tone lands in the bin of its
frequency and that a frame's strongest bin is tied to the energy of its samples. The
fault still not stopped changes a level by under a tenth of a decibel at this frame
length; `iq-spectrum`'s own tests, at 4096 points, stop it. The thirteen that only the
pinned seeds stop change a level, a figure of the report or which samples a frame
holds: the properties say the books add up and the levels are in range, not that a
level is right.

`emitter_area` came next, with thirty-seven seeds. It found no defect in
`emitter-position`: on every scene tried, the arrivals of one burst were kept together
and an area given held the emitter. Run by hand, 300 s, without the sanitizer, under a
memory limit of 2048 MB:

```
emitter_area:  Done 418710 runs in 301 second(s)   cov 340 -> 451   0 crashes
```

It has not run in CI.

### What the `emitter_area` check stops

41 faults were put into `emitter-position`, one at a time: a bound on a time, on an
antenna's place or on the signal's speed left out or put on the wrong side; a distance
without its height; cells dropped when there was no room, or only two of four looked
at; the box round the cells drawn from the wrong side; an edge or a limit not checked;
arrivals tied on one end of their intervals only. This crate's tests were run on each,
after they were seen to pass with no fault put in:

| | Faults |
|---|---|
| A test of this crate failed | 40 |
| of those, a stated property failed (on seeds, on mutations or on random bytes) | 31 |
| of those, only the test that pins the thirty-seven seeds | 9 |
| Nothing here failed | 1 |

The first run stopped 29 of 41, and most of the twelve it missed showed what the check
did not try, not faults too small to matter: every receiver had the same clock bound, no
station stood outside the height range or far above another, no emitter lay at one edge
only, no area was long one way, and a burst split into single arrivals was seen by no
property, since no group shows it. Ten seeds, a clock bound of its own for every other
station, and two properties (no arrival of a whole burst is left alone; an area given
keeps clear of the edge) were added. The fault still not stopped lets two arrivals at
one station be tied to each other; it changes a result only when their intervals
overlap and they then fit different partners, and `emitter-position`'s own tests stop
it. The nine that only the pinned seeds stop make an area wider or move its box without
breaking a promise: the properties say an area holds the emitter, not that it is as
small as it can be.

`update_store` and `track_pair` came together, with forty-five and twenty-four seeds.
`track_pair` found no defect in `track-check`. `update_store` broke nothing that
`sensor-update` states, and showed one thing its rules allow that the requirement they
follow does not: when the kept image cannot run, the other slot's image is started and
becomes the kept one even if it was offered and never kept. At first that was written
down in [`sensor-update`'s README](../sensor-update/README.md) and the check counted
such starts. Later the same day the rules were changed: the store marks a slot as
holding nothing proven before an image is written to it, the mark goes only when an
image is kept, and nothing is started off trial from a marked slot. The check now
forbids such a start, follows the new step (the mark is written first, and that write
can be cut like any other), and has forty-nine seeds. Run by hand, 300 s each, without
the sanitizer, under a memory limit of 2048 MB, `update_store` before the change and
after it:

```
update_store:  Done 2853012 runs in 301 second(s)    cov 232 -> 260   0 crashes
track_pair:    Done 95852201 runs in 301 second(s)   cov 61 -> 83     0 crashes
update_store:  Done 3621482 runs in 301 second(s)    cov 249 -> 280   0 crashes   (after the change)
```

Neither has run in CI.

### What the `update_store` check stops

After the change to the rules, 65 faults were put into `sensor-update`, one at a time
(57 before it, and eight more for the mark): in the rules, a condition for a
start, an offer, a keeping or a giving up left out or turned round, a count of starts
not used up, the floor not raised, a report of the wrong kind, the mark not set, not
kept, not cleared or not asked about; in the store, a field
not written or written elsewhere, a number allowed that no write has, a copy taken as
whole without the comparison that makes it so, the older copy taken for the newer, a
contradiction read as a state, a write aimed at the copy that holds the newest state.

| | Faults |
|---|---|
| A test of this crate failed | 64 |
| of those, a stated property failed (on seeds, on mutations or on random bytes) | 59 |
| of those, only the test that pins the forty-nine seeds | 5 |
| Nothing here failed | 1 |

The run of all 65 stopped 62, 57 of them by a property. Two of the three left were
stopped only by `sensor-update`'s own tests: a trial read back of an image that counts
as proven, and staging that does not set the mark where the caller left `receive` out
(this check's unit never leaves it out). A property was added for each, and each of the
two was then put in again alone and stopped. The third is the one below that changes
nothing.

Before the change, with 57 faults: the first run stopped 55, 45 of them by a property. Six properties were added for what
only the pinned seeds had stopped or nothing had: a whole copy's form stated here and
not asked of the crate, which two whole copies are taken, the image whose trial ends at
a start not being started at it, no trial staged without a start, and a report from the
slot that is not on trial changing nothing. That last one nothing in `sensor-update`'s
own tests stopped either; it has a test there now.

Before and after the change, the five that only the pinned seeds stop are the same:
they change the layout of a copy and nothing else (the layout byte, the number written
once, three changes to the checksum). A store written and read by the same code works
as before, and the seeds written out byte by byte from the layout, not by the crate,
are what notices. The one fault nothing stops changes nothing: it lets the write's
number wrap where it cannot reach the end, since a copy with the last number is never
whole.

`clock_life` came last on 2026-12-28, with twenty-two seeds, and found a defect in
`evidence-time` on its seeds, before any mutation: the stamp of an event that the sensor
timed early, by an amount the caller stated, could have an interval that ended before the
event. The drift was taken up to the count the event was timed at and not over the timing
error as well. In the seed with the most drift a configuration may state, an event timed
10 ms early lay 1,111 µs outside its interval; at 100 parts in a million it is 1 µs. The
crate's own simulations always timed events exactly. It is fixed there, with a test of
the worked figures. Run by hand afterwards, 300 s, without the sanitizer, under a memory
limit of 2048 MB:

```
clock_life:  Done 1647898 runs in 301 second(s)   cov 139 -> 142   0 crashes
```

It has not run in CI.

`airtime` followed the same day, with eighteen seeds, and found no defect in
`slice-airtime`'s tally. Run by hand, 300 s, without the sanitizer, under a memory limit
of 2048 MB:

```
#19	INITED cov: 175 ft: 469 corp: 18/646b exec/s: 0 rss: 26Mb
#7506990	DONE   cov: 188 ft: 963 corp: 225/12932b lim: 4096 exec/s: 24940 rss: 28Mb
Done 7506990 runs in 301 second(s)
```

It has not run in CI.

`airtime_meter` followed, with twenty-one seeds, and found no defect in the meter. While
its seeds were pinned it showed a wrong statement in the check itself: with the highest
threshold a level can still be on air when the floor is low. The statement was corrected
and a seed was added for each side of it. Run by hand, 300 s, without the sanitizer, under
a memory limit of 2048 MB:

```
#22	INITED cov: 180 ft: 401 corp: 16/283b exec/s: 0 rss: 26Mb
#11480840	DONE   cov: 183 ft: 707 corp: 109/3397b lim: 4096 exec/s: 38142 rss: 27Mb
Done 11480840 runs in 301 second(s)
```

It has not run in CI.

`graph_ledger` followed, with twenty-two seeds, and found two defects in `rf-graph-cost`'s
ledger before it had any. An edge pushed out to make room could be the last one at a node
the new edge needed: the node went with it and came back with a new first-seen time,
charged to the writer of the new edge, whatever that writer's quota. And a write refused
because two new nodes wanted the last place could already have pushed out an edge of
someone else's. Both are fixed: the ledger takes hold of both nodes before any edge goes.
It also counted an edge from a node to itself as needing two places; no record makes such
an edge, and that is corrected too. The crate has a test for each, and all three fail on
the ledger as it was. The pinned figures of its scenes did not move. The graph's own
table has the first order of steps still; see the crate's README. Run by hand, five runs of
60 s side by side, without the sanitizer, each under a memory limit of 2048 MB; no crash:

```
seed 1: 64861 runs in 61 s, cov 588 to 689
seed 2: 62098 runs in 61 s, cov 588 to 683
seed 3: 61227 runs in 61 s, cov 588 to 688
seed 4: 67051 runs in 61 s, cov 588 to 691
seed 5: 63732 runs in 61 s, cov 588 to 681
```

It has not run in CI.

`band_lookup` came last, with fourteen seeds, and found a defect in `band-plan` before it
had any. A span is stated by its centre and its width. When the lower edge would lie
below zero it was cut there, and the upper edge was then taken from the cut one: a span
134 MHz wide around 2 kHz, which ends at 67 MHz, was said to end at 134 MHz, and could
meet a band or cover a frequency above its end. The upper edge is now taken from the
centre. The crate has a test for it that fails on the lookup as it was. With this every
crate in `os/rf` is run by at least one check. Run by hand, five runs of 60 s side by
side, without the sanitizer, each under a memory limit of 2048 MB; no crash:

```
seed 1: 419859 runs in 61 s, cov 173 to 178
seed 2: 501006 runs in 61 s, cov 173 to 178
seed 3: 512935 runs in 61 s, cov 173 to 178
seed 4: 514035 runs in 61 s, cov 173 to 178
seed 5: 478768 runs in 61 s, cov 173 to 178
```

It has not run in CI.

`node_exchange` was written beside the crate it checks, with twenty-eight seeds, and found a
defect in it before either was committed: a node that had forgotten where it stood fixed
its place on the first frame to arrive, also when that was not the peer's lowest, and
later counted records it had taken before as missing. Only a record in its turn fixes the
place now, and the crate has a test for it. Run by hand, five runs of 60 s side by side,
without the sanitizer, each under a memory limit of 2048 MB; no crash:

```
seed 1: 953947 runs in 61 s, cov 455 to 1172
seed 2: 904708 runs in 61 s, cov 455 to 1164
seed 3: 930270 runs in 61 s, cov 455 to 1156
seed 4: 922185 runs in 61 s, cov 455 to 1168
seed 5: 942396 runs in 61 s, cov 455 to 1163
```

It has not run in CI.

`heard_by_both` was written beside the module it checks and found nothing in it. Run by
hand from twenty-eight seeds, five runs of 60 s side by side, without the sanitizer, each
under a memory limit of 2048 MB; no crash:

```
seed 1: 270272 runs in 61 s, cov 261 to 336
seed 2: 245731 runs in 61 s, cov 261 to 336
seed 3: 238506 runs in 61 s, cov 261 to 336
seed 4: 256600 runs in 61 s, cov 261 to 336
seed 5: 273856 runs in 61 s, cov 261 to 336
```

It has not run in CI.

When each window came to be told on a scale the caller chooses, all 64 faults of a list
written anew for the changed lines were stopped again, each by a stated property, and five
more runs of 60 s, 755,373 in all, found no crash.

`peer_clock` was written beside the module it checks and found nothing in it. Run by hand
from twenty-three seeds, five runs of 60 s side by side, without the sanitizer, each under
a memory limit of 2048 MB; no crash:

```
seed 1: 1956472 runs in 61 s, cov 133 to 146
seed 2: 2136629 runs in 61 s, cov 133 to 146
seed 3: 1780175 runs in 61 s, cov 133 to 146
seed 4: 1934840 runs in 61 s, cov 133 to 146
seed 5: 1934178 runs in 61 s, cov 133 to 146
```

It has not run in CI.

`node_restarts` was written beside the module it checks. Before any run, writing it
showed a defect in the code as merged: how many records were known to be missing, and that
a peer had started again, were not part of the position a node keeps, so a restart
between a datagram that showed them and the next record taken lost them. They are part of
it now (`Owed`). The check's first runs then failed three times, each time on the store:
a write cut short over a damaged copy could bring back an older state with its peers and
places. A node that begins knowing nothing now erases both copies first, and the check
asks "before or new" only of a write over a whole or an erased copy. Run by hand from
thirty seeds, five runs of 60 s side by side, without the sanitizer, each under a memory
limit of 2048 MB; no crash:

```
seed 1: 831681 runs in 61 s, cov 678 to 1031
seed 2: 814526 runs in 61 s, cov 678 to 1028
seed 3: 811222 runs in 61 s, cov 678 to 1030
seed 4: 803214 runs in 61 s, cov 678 to 1029
seed 5: 776329 runs in 61 s, cov 678 to 1024
```

It has not run in CI. `node_exchange` was run again the same way, since a position now
carries what is owed: 3,911,129 runs, no crash.

The check then came to stand on `life`, which does what the check itself had done between
`node` and `kept`, and the two enrol each other anew while the node runs. Thirty seconds
of random lives failed three ways, all three in the check: it took the node's own running
number for the number a record is sent under, which differ once a peer is put in its
place a second time, and it asked that no answer wait where one may until the node next
sends. Run by hand again from thirty-seven seeds, the same way; no crash:

```
seed 1: 702493 runs in 61 s, cov 769 to 1130
seed 2: 699152 runs in 61 s, cov 769 to 1125
seed 3: 683425 runs in 61 s, cov 769 to 1131
seed 4: 677745 runs in 61 s, cov 769 to 1128
seed 5: 690262 runs in 61 s, cov 769 to 1131
```

It has not run in CI.

The records the node took then went into places of a store (module `held`), where the
check had kept them in a list of its own, and the node says at each start what its places
hold. Random lives found nothing, in the check or in the crate. Writing the check found
that a record may be let go of only when both copies of the node's store stand past it:
with one, losing that copy puts the node behind a record it no longer holds, and it
takes the record again or the next one calls it missing. `kept` now knows what the older
copy holds, and can be asked for the write that brings it up. Run by hand again from
fifty-two seeds, the same way; no crash:

```
seed 1: 519924 runs in 61 s, cov 1076 to 1504
seed 2: 505020 runs in 61 s, cov 1076 to 1510
seed 3: 520415 runs in 61 s, cov 1076 to 1508
seed 4: 524282 runs in 61 s, cov 1076 to 1509
seed 5: 518615 runs in 61 s, cov 1076 to 1511
```

It has not run in CI.

The node, its store and its places then became one value (module `station`), and the
check does what that value names in place of choosing the order of the writes itself.
What random lives and the faults found is under "What the `node_restarts` check stops".
The first five runs by hand stopped twice, on a third fault: a mark's place erased before
the places of the records it sets apart, so that with the power gone in between the
records were said to be held under the enrolment the place had by then. `held` now names
the places to erase in the order their entries were kept. Run by hand again from
sixty-four seeds, the same way; no crash:

```
seed 1: 402609 runs in 61 s, cov 1447 to 2070
seed 2: 399394 runs in 61 s, cov 1447 to 2059
seed 3: 389354 runs in 61 s, cov 1447 to 2066
seed 4: 378285 runs in 61 s, cov 1447 to 2079
seed 5: 378070 runs in 61 s, cov 1447 to 2063
```

The same five again, which the fuzzer takes much the same way: 1,935,663 runs, no crash.
It has not run in CI.

`station_peers` was written for the same module with three peers in place of one.
Writing it showed a gap before any of it ran: a peer enrolled after the start was
written to one copy of the store, and a record could be taken before the second. With
that copy lost, the records in the places were of a peer the node no longer knew, or
knew under the enrolment before, and they could be taken again. `station` now takes no
record until both copies hold who the peers are, and `node_restarts` holds it to that
too. Random lives then stopped on the first form of that rule: an enrolment that changed
nothing the store holds asked for no write, and the node waited for one without end. It
is corrected, with a test in the crate. `node_restarts` was run again by hand from its
sixty-four seeds, the same way; no crash:

```
seed 1: 370087 runs in 61 s, cov 1494 to 2096
seed 2: 373054 runs in 61 s, cov 1494 to 2080
seed 3: 393289 runs in 61 s, cov 1494 to 2095
seed 4: 370037 runs in 61 s, cov 1494 to 2097
seed 5: 357713 runs in 61 s, cov 1494 to 2100
```

The first random lives of `station_peers` stopped in four places. All four were the
check's own account of what a copy of the store says after a change of hands that writes
nothing; the module was right. After that 2,803,542 random lives in 40 s stopped nowhere.
Run by hand from forty-four seeds, five runs of 60 s side by side, without the
sanitizer, each under a memory limit of 2048 MB; no crash:

```
seed 1: 383145 runs in 61 s, cov 913 to 1451
seed 2: 371093 runs in 61 s, cov 913 to 1450
seed 3: 362616 runs in 61 s, cov 913 to 1455
seed 4: 374446 runs in 61 s, cov 913 to 1455
seed 5: 379434 runs in 61 s, cov 913 to 1445
```

An earlier form of the check, which did not yet judge the answers that leave, ran
1,973,700 inputs the same way with no crash. Neither target has run in CI in this form.

`channel_occupancy` was written beside the crate it checks and found nothing in it. Its
first random inputs stopped once, on the check itself: it closed the last window at the
end of the clock, and a window that begins less than its length before that never closes.
The crate's README now says so. After that 30,697,899 random inputs in 30 s stopped
nowhere. Run by hand from thirty-four seeds, five runs of 60 s side by side, without the
sanitizer, each under a memory limit of 2048 MB; no crash:

```
seed 1: 377167 runs in 61 s, cov 205 to 210
seed 2: 486683 runs in 61 s, cov 205 to 212
seed 3: 372466 runs in 61 s, cov 205 to 210
seed 4: 351978 runs in 61 s, cov 205 to 210
seed 5: 403932 runs in 61 s, cov 205 to 212
```

The seeds reach nearly all of it, so the fuzzer had little left to find. It has not run
in CI.

`channel_change` was written beside the module it checks and found nothing in it:
11,311,268 random inputs in 30 s stopped nowhere, and five runs of 60 s from thirty-four
seeds made 2,656,919 runs with no crash. It then took `sensor-detect`'s watch for any
band beside the follower: 7,914,784 random inputs in 20 s stopped nowhere, and run by
hand again in that form, five runs of 60 s side by side, without the sanitizer, each
under a memory limit of 2048 MB; no crash:

```
seed 1: 615460 runs in 61 s, cov 210 to 217
seed 2: 681219 runs in 61 s, cov 210 to 217
seed 3: 697458 runs in 61 s, cov 210 to 217
seed 4: 657529 runs in 61 s, cov 210 to 217
seed 5: 674925 runs in 61 s, cov 210 to 217
```

It has not run in CI.

`aircraft_samples` was written beside the module it checks and found nothing in it. Run by
hand from nineteen seeds, five runs of 60 s side by side, without the sanitizer, each under
a memory limit of 2048 MB: 765,787 runs, cov 98 to 159, no crash. It has not run in CI.

`droneid_samples` found one defect. **A burst that begins with the first sample was lost** when
its start was judged a sample or more too early, which would have been before there were any:
of 60 made-up ones 8 were. Three of the first five runs stopped at it within a minute; it has
a test in the crate. With more noise in the scenes a measurement of 9,600 bursts then showed a
second: **two were lost whose spacing looked best one symbol late**, since the reader tried
that place and one later and none earlier. It tries all three now, 25,000 bursts were all
read, and that has a test too. Run by hand again after both from thirteen seeds, five runs of 60 s side
by side, without the sanitizer, each under a memory limit of 2048 MB: 28,051 runs, cov 232
to 240, no crash. `droneid_levels` found nothing in the module it checks:
from twelve seeds, 348,395 runs in the same way, cov 88 to 96, no crash. `dji_droneid` was run
again after the gate came to ask for the CRC: 21,876,749 runs, cov 119 to 204, no crash. Its
fixed-seed test had found that a frame whose CRC holds, with no serial number that can be
printed and no position, became a record with nothing in it; it becomes none now. None of
these has run in CI.

`channel_cut` was written beside the module it checks and found nothing in it; the crate's
own tests had found a sample rate of nought dividing by nought in place of being refused.
Run by hand from fourteen seeds, five runs of 60 s side by side, without the sanitizer, each
under a memory limit of 2048 MB: 800,385 runs, cov 98 to 127, no crash. It has not run in CI.

`ship_samples` was written beside the module it checks. Working out its second account
showed one thing before it ever ran: a message one bit too long, with five 1s before the
flag and no 0 stuffed after them, was read as one of the right length. The reader now
refuses it. Run by hand from eighteen seeds, five runs of 60 s side by side, without the
sanitizer, each under a memory limit of 2048 MB: 341,767 runs, cov 294 to between 333 and
335, no crash. It has not run in CI.

`tracks_several` was written beside the module it checks and found nothing in it:
39,191,385 random inputs in 25 s stopped nowhere. Run by hand from thirty seeds, five
runs of 60 s side by side, without the sanitizer, each under a memory limit of 2048 MB;
no crash:

```
seed 1: 2180286 runs in 61 s, cov 278 to 354
seed 2: 2227361 runs in 61 s, cov 278 to 354
seed 3: 2157070 runs in 61 s, cov 278 to 354
seed 4: 2222460 runs in 61 s, cov 278 to 354
seed 5: 2253389 runs in 61 s, cov 278 to 354
```

An earlier form of the check, whose senders' keys all differed in their low bits, made
7,844,168 runs the same way with no crash; the fault account below says why it was
changed. It has not run in CI.

`two_nodes` was written beside the module it checks and found nothing in it. Run by hand
from twenty-seven seeds, five runs of 60 s side by side, without the sanitizer, each under
a memory limit of 2048 MB; no crash:

```
seed 1: 201387 runs in 61 s, cov 662 to 938
seed 2: 202500 runs in 61 s, cov 662 to 927
seed 3: 205545 runs in 61 s, cov 662 to 935
seed 4: 201410 runs in 61 s, cov 662 to 932
seed 5: 205105 runs in 61 s, cov 662 to 931
```

It has not run in CI. A record may now state that its sender has no common time, so
`node_exchange` and `heard_by_both` were run again the same way: 2,513,655 and 725,099
runs, no crash.

### What the `node_restarts` check stops

31 faults were put into `kept` one at a time (one start write in place of two, or none;
the epoch not raised; an answer let go at once, when its place is equal and not yet
reached, by the number alone, or for any place in the store; an answer before the epoch
is kept; a place not noted, or not held back; a write counted that was not the one asked
for; a record held that does not move the place, moves it back, or is compared by number
alone; the same copy written twice; the older copy read as the newer; the count of missing
records, the epoch or the place not written or not read), in scratch copies, and 5 into
the lines that carry what is owed through a position. The first run stopped 27 of 32 in
`kept`, one only by the test that pins the seeds, and 3 of 7 for what is owed. What that
showed:

- One entry was no fault: which copy an empty store is first written to. It was dropped.
- One field was dead. A position could not say "first", so the field was removed, and two
  entries with it.
- The other node never started again in the check. It does now.
- The check told the keeper only the newest record held. It now tells every record held,
  newest first, and the rule says any order will do.
- **Three seeds did not do what they were named for.** No life in them began with
  something owed, so the faults in those lines were stopped only when a mutation happened
  on one. The run now counts such lives, the seeds were rebuilt, and a test holds each to
  its name.
- The check's own count of what is missing after the other node starts again was wrong:
  it left out what was known to be missing of the life before. It is a bound now, not an
  equality, because a power cut may take that knowledge.

After that, 30 of 31 and 5 of 5 were stopped, each by a stated property. The one left, an
answer held for a peer that was then enrolled anew, could not be seen: the check began
every enrolment with a new keeper. A test in the crate stopped it. The 73 faults of
`node_exchange` were run again on the changed file and all stopped, and that check stops
the same 5 for what is owed.

With `life` under the check, 22 faults were put into it (a store that holds nothing
resumed, one that holds a life begun anew; a copy taken for erased that is not; peers put
back with no place, or under the epoch before; a peer enrolled after the node spoke with
no new epoch, or with one when it had not; the keeper not told of a peer; an answer let
through, or its place not noted; frames before the epoch is kept; answers never given
out, or behind everything else; a write counted whatever it was) and 4 more into `kept`
for the epoch taken within a life. The first run stopped 20 of 22 and all of `kept`, one
of those only by the test that pins the seeds. Three properties were not stated and are
now: an answer that waited leaves ahead of anything else, a write that was not asked for
counts for nothing, and the epoch after an enrolment is the next one exactly when
something had left. After that all 22 and all 35 were stopped, each by a stated property,
the one that was left above among them. `node_exchange` was not run again: the file it
checks changed by one line that names a module.

With `held` under the check, 25 faults were put into it (a word of a record not written,
or read from the wrong bit; a place taken for an entry without comparing it byte for byte;
the order of keeping begun again at each start, or never moved on; a place that is not
erased taken for one that is, or one erased to ones for one that is not; a mark never
written, written with nothing to set apart, or read as nothing; records before a mark
still said to be held, and records after it not; the newest handed on first; a record
let go of when one copy stands past it, when a copy stands at it, when none knows the
peer, or always; a record of an enrolment before that cannot go; an entry let go of that
stays in its place) and 7 more into `kept` for what the older copy holds and the write
that brings it up. The first run stopped 24 of 25 and all 7. The one left, a copy that
stands at a record taken for one that stands past it, needs a write between two records,
and no seed had one; one was added. The check as it now was also no longer stopped three faults from
the lists before: an enrolment that takes no new epoch when only an answer had left, and
two in how a start is told what is held, one stopped by pinned values alone. It had
stopped the first by chance among random lives, and the other two because it told the
records newest first, which the places did not. It tells them last place first again,
and two seeds were added for the cases. After that all 25, all 7, and all of the 35, 22
and 5 from before were stopped, each by a stated property.

With `station` under the check, the check no longer chooses the order of the writes: it
does what the node names. Random lives then found two faults in `station` before any
fault was put in. A mark owed for records that were let go of before it was written was
written later, where it set apart the records of the enrolment the place then had. And a
life that had not written a copy yet let go of nothing, though a record of an enrolment
before, or a mark, may always go. Both are corrected, with a test of the crate for each.

35 faults were then put into `station` (a start that does not say what is held, or
begins with records in its places; a place written or a copy written out of its turn; a
place not erased first; something else than what was named counted; what did not read
back counted; a record or a mark forgotten once written, or not; a place that changes
hands, or a record taken, while a record or a mark waits; a record taken with no place
free, or turned away with one free; a mark not owed when it is, or owed when it is not;
a record let go of against what the node is about to write, or kept when both copies
stand past it; the write that lets a record go not asked for). The first run stopped 26.
What that showed:

- The check always did what was due before it handed the node anything, so a node that
  took a record while another waited was never seen. It now hands in first and expects
  to be told to wait.
- No write in the check ever failed to read back. One now can, for a place and for an
  erasure, with three seeds.
- A copy of the store offered while a place was due was refused by the parts beneath,
  whatever `station` did. The check now offers the copy the life would write next.
- One rule was stricter than anything needs: no record while a place waits to be
  erased. The place is erased first in any case. The rule was removed, and its fault
  with it.
- Two faults differ only where the check never goes: a peer withdrawn, and an enrolment
  refused because no epoch is left. A test of the crate stops each, run by hand on a
  scratch copy. Two more change a line that cannot be reached, and were dropped.

After that all 30 left were stopped, each by a stated property, and the lists from before
were run again on the check as it now is. Two faults were no longer stopped by a stated
property. One, a start that believes the record it is told last, was stopped by pinned
values alone: the places now say what is held in their own order, and no seed had a newer
record in a lower place. One was added. The other, a write to the store counted whatever
the keeper says of it, cannot be seen through `station`, which offers `life` only the
write it asked for; the crate's own tests stop it, with one line added to them.

The fuzzer then found what neither the faults nor forty seconds of random lives had: the
order of two erasures (above). Two faults for it were added to the list of `held`: the
lowest place erased first, and a place that holds nothing erased ahead of those let go
of. With that, all 35, 7, 5 and 27 of `kept`, what is owed and `held`, all 30 of
`station`, and 21 of the 22 of `life`, are stopped by a stated property of the check.

When `station` came to take no record before both copies hold who the peers are, seven
faults for that rule were added to its list (the rule left out for a record; a start, an
enrolment or a copy write that says the copies hold the same when they do not; an
enrolment after which they are never said to), and all 37 are stopped by a stated
property. The lists from before were run again. Two faults of `kept` are no longer
stopped by the check: an answer that leaves before another epoch is in both copies, and
the second write of a start not asked for. Through `station` neither can be reached now,
since no record is taken before both copies are written. The crate's own tests stop
both, one of them with a test added for it; they were run by hand on a scratch copy. The
other 33 of `kept`, and all 7, 5, 27 and 21 of 22 of the rest, are stopped as before.

### What the `station_peers` check stops

42 faults were put into the crate one at a time, in scratch copies: 19 into `station`
(the both-copies rule left out, or said to hold when it does not; a mark, a record or a
datagram given to another peer's place; a mark still due forgotten when another place
changes hands; no place changing hands before both copies are written, which is
stricter than stated), 11 into `held` (another peer's mark setting records apart; a mark
for records that are another peer's; a record, a mark or what is held read or written
under another peer's place), 2 into `life` and 10 into `kept` (an answer covered by
another peer's place, sent to another peer, or kept for a peer that is gone or enrolled
anew; a place noted for another peer). The first run stopped all 32 of the first three
lists by a stated property, and 8 of the 10 of `kept`: an answer covered by another
peer's place was stopped by pinned values alone, and an answer kept for a withdrawn peer
by nothing. The check now says that in the end no answer waits, and has a seed for each.
After that all 42 were stopped, each by a stated property.

### What the `channel_occupancy` check stops

52 faults were put into `channel-occupancy` one at a time, in scratch copies: a channel
outside the plan let in, or a centre one channel off; each refusal left out, made
stricter, or put after another; the books not kept; time, samples, levels or the mean
added up wrongly, or under another channel; a window closed late, or as long as was set
whatever its last dwell; the sums of one window left for the next; figures for a channel
heard too little, or none for one heard just enough; a share or a mean rounded the other
way; a floor where every sample was at the level; and the observation handed on with
another centre, value or share. The first run stopped all 52, each by a stated property.
The checks of a set-up are not among them: the check always states a whole one, and the
crate's own tests hold those.

### What the `channel_change` check stops

41 faults were put into `channel_occupancy::change` one at a time, in scratch copies: a
refusal left out, made stricter or put after another; the books not kept; a share that is
exactly the occupied or the quiet one counted as neither; a share between the two, or one
of the kind that stands, no longer ending a stretch; a gap one too short, any gap passed
over, or a stretch joined across a restart; the two times exchanged, a stretch of exactly
the time counted as longer, or its last window left out; a first stretch said as a
change; a change said with another start, another moment, the other name, or a figure for
how long after across two clocks; and one channel's shares kept under another. The first
run stopped 39, each by a stated property. The other two change nothing that can be
seen: one alters a comparison on a branch where the two boots already differ, and one
leaves a finished stretch in place that the next share replaces whatever it is.

20 more were put into `sensor_detect::occupancy`, which hands a unit's aggregates to the
same rule: a band found by its centre alone, or by the nearest one; the unit's boot or the
window's length not passed on; a count not kept or kept under another name; a first
stretch said as a change; a change said with another boot, start or name, or with a figure
for how long after across two clocks; and the bands kept in another order than they were
given. The first run stopped 19, each by a stated property. The other names the band by
the aggregate's own centre and width in place of the stored ones, which are equal.

### What the `rid_ingest` check stops in the pages that wait

`rid-ingest` keeps the signature pages of up to four transmitters of which nothing else
has arrived. `rid_ingest` hands the payloads of whole frames to that table and keeps its
own account of who has sent pages alone, when one last added something, and what. Five
seeds were added: three pages before the identifier; two senders mixed; five senders for
four places; and a wait of exactly the time to live, and of a tenth of a millisecond more.

18 faults were put in one at a time, in scratch copies: pages not kept, not handed on or
handed on twice; another sender's pages given; two senders taken for one; the wait
counted wrongly or never ended; the wrong set given up when a fifth sender comes; a place
taken by a payload with no page in it. All 18 were stopped, each by a stated property.
When two sets were last added to at the same moment, which of them goes is not promised,
and the check stops comparing there.

Run by hand, five runs of 60 s side by side, without the sanitizer, each under a memory
limit of 2048 MB: 19,659,258 runs, cov 607 to between 1023 and 1027, no crash. It has not
run in CI in this form.

### What the `iq_samples` check stops in the correction of a recording

`capture-replay` works out from a recording's sums what makes its two branches alike,
and takes it out of every sample in a second run. `iq_samples` reads the samples itself
in the three whole-number formats and holds both to that. Four seeds were added: a
quarter of I in Q; Q at a sixteenth of I, and Q a copy of I, for which no correction is
stated; and one whose correction moves five samples out of 16 bits.

33 faults were put in one at a time, in scratch copies: in how a sample is corrected (an
offset, the leak or the gain left out, turned round or in another order; rounding; what
happens past 16 bits, and whether it is counted), in how the figures are worked out from
the sums, in the limits of what is stated, and in the reader (the correction not used,
used on one branch, or put into the sums of what was read). The first run stopped 31,
three of them only by a pinned figure. That was a gap in the check, which held the
branches to be alike and never worked a corrected sample out; it now does, for every
sample. The second run stopped all 33, each by a stated property.

Run by hand in that form, five runs of 60 s side by side, without the sanitizer, each
under a memory limit of 2048 MB: 276,758 runs, cov 616 to between 702 and 708, no crash.
A run reads the recording about ten times over, so there are far fewer of them than for
a parser. It has not run in CI in this form.

### What the `adsb_frame` check stops in the keeper of several aircraft

`adsb-decoder`'s `places::Keeper` pairs the frames of several aircraft by sender.
`adsb_frame` runs every frame it reads through one, a second a frame with a pair within
three, beside an account of each sender's last even and last odd report, and hands every
place on to the tracker of several senders. Five seeds were added: two aircraft mixed;
a pair too far apart with another aircraft's frames between; a pair from an aircraft
that moved a tenth of a degree in a second, whose place is six degrees off; a
transponder and another kind of sender under one address; and more aircraft than a
table of two holds.

18 faults were put into the keeper one at a time, in scratch copies: the kind of sender
left out of the key, or half the address; the tracker handed the bare address, or no
time; a frame at the same moment refused; a report not counted; every frame taken for
the first sender held; a report kept in the wrong seat, or not kept; a pair of exactly
the time refused, or of any age accepted; a report paired with one of its own format;
the two in each other's seats; the place of the earlier report given; "no pair" and
"waiting" said for each other; a frame that is no position report taken; and a newcomer
inheriting the reports of the sender whose place it takes. The first run stopped 15.

The three it missed were gaps in the check, and each is closed: no seed had a sender
that is not a transponder; the keeper's books were not read; and the check's table of
64 places was never full, so it now also runs a keeper with two places that forgets
after two seconds and holds it to give no place the first does not. The second run
stopped all 18, each by a stated property. Run by hand in that form, five runs of 60 s
side by side, without the sanitizer, each under a memory limit of 2048 MB: 15,984,229
runs, cov 119 to between 162 and 164, no crash. It has not run in CI in this form.

### What the `ais_line` check stops in the hand-over to the tracker

`ais-decoder` hands a position report to `track-check`'s tracker of several senders as
the sender's number, its place and the time of reception. `ais_line` holds that on every
line, and runs the lines through a tracker beside an account of where each sender was
last. Three seeds were added: lines of three ships mixed, two of which jump within a
second of each other; one ship that jumps between the lines of two others and a line
that is no report; and a ship that says it has no position between two of its reports.

7 faults were put into the hand-over one at a time, in scratch copies: every sender
under one key, or under part of its number; the time not passed on; a place off the
globe handed over; a place mirrored; a small craft's report not handed over, or handed
over under another number than a large vessel's. All 7 were stopped by a stated
property. Run by hand, five runs of 60 s side by side, without the sanitizer, each
under a memory limit of 2048 MB: 8,110,777 runs, cov 134 to between 217 and 221, no
crash. It has not run in CI in this form.

### What the checks stop in the count of values beside the first

`rf-evidence` keeps the first value of a kind that a Remote ID payload carries. Since
2026-12-29 it also counts every other one, and `rid_message`, `rid_framing` and
`rid_ingest` hold that count, on every payload they read, to a second account taken one
message at a time. Two seeds were added for it: a pack with two different values of each
of the four kinds, and one where a value comes again unchanged between two others.

11 faults were put into the count one at a time, in scratch copies: the same value
counted and another not; every second value counted, or none; a message with no usable
value counted; the first value counted as well; the second value taken into the record
in place of the first; a value counted under another kind, for three of the four kinds;
a count that stops at one; and one kind left out of the count a caller gets without the
record. All 11 were stopped by a stated property. Run by hand on `rid_message`, five
runs of 60 s side by side, without the sanitizer, each under a memory limit of 2048 MB:
16,164,887 runs, cov 222 to 388, no crash. It has not run in CI in this form.

### What the `tracks_several` check stops

36 faults were put into `track_check::several` one at a time, in scratch copies: the two
refusals in the other order, one left out, one made stricter; a count not kept or kept
under another name; a sender forgotten at exactly the time, only when it reports itself,
or counted as forgotten and kept; a report paired with another sender's; the clock's
allowance left out or taken twice; the verdict on the wrong places; the last place or the
last time not kept, or not kept after a jump; a jump not marked, or marked a moment
early; the count taken one moment short, over all time, never under two, or always one;
the newest sender given up in place of the oldest, or the one placed last of two heard
at one moment; a jump inherited by whoever takes a place; and the receiver's last time
not kept. The first run stopped 34.

One of the two it missed was a gap in the check: senders were told apart by the low half
of their key alone, and every key the check made differed there. The keys now differ
from each other in one or two bits anywhere in the word, the crate has a test with keys
one bit apart at each of the 32 places, and the second run stopped that fault and the
other 34, each by a stated property. The last one takes a free place from the other end
of the table, which changes nothing that can be seen.

### What the `aircraft_samples` check stops

28 faults were put into `adsb_decoder::pulses` one at a time, in scratch copies: a pulse of
the preamble moved, left out or added; the weakest pulse or the strongest gap not kept; a
tie let through, or a pulse asked to be twice a gap; a bit read from the wrong halves, the
other way round, in the other bit order, or a tie read as a 1; the next frame looked for
too early or too late; a start stated one sample off; one branch left out, or taken
without its square; a power kept too small, or taken off by half; a count not kept; and
one sender's frames left out. The first run stopped 26. The two it missed were gaps in
the seeds: no bit with two equal halves, and no frame that begins in the last half
microsecond of another, which is empty when the last bit is a 1. With a seed for each the
second run stopped all 28 by a stated property.

### What the `ship_samples` check stops

38 faults were put into `ais_decoder::signal` one at a time, in scratch copies: NRZI undone
the wrong way; a stuffed 0 kept, or a 0 taken out after four 1s; seven 1s taken for a flag
or let pass, or six taken for the end of a message; a message begun without a flag, or
not begun at every flag; bits held in the wrong order or over old ones; half the check
sequence compared, or its bytes swapped, its start or its polynomial changed; the payload
built wrong; the average too long or too short; an offset changed, doubled or not used;
one message handed on twice, or the next one suppressed; a count not kept; the end stated
one sample off; and the sum cut to 16 bits. The first run stopped 30 by a stated property.
What it showed: no seed ended in five 1s before the flag, the check read the offsets from
the crate it checks, and two of the faults did nothing or next to nothing and were
replaced. The second run stopped 35. The three left change nothing that can be seen here:
a tie moved by one unit, the offsets taken in mirrored order, and the time in which a
message is not handed on again one sample longer.

### What the `channel_cut` check stops

32 faults were put into `iq_spectrum::channel` one at a time, in scratch copies: each
refusal left out or moved by one; the shift the wrong way round, in too few steps or
stopped at the end of its count; the branches mixed up; a sample left in an average or
half in it; an average rounded down, or cut to 32 bits; the averages as long as the room
for them; the first output too early or the rate wrong; the gain cut short; the edge of
the range missed; and counts not kept. The first run stopped 28 by a stated property. The
check then learned to try an output rate below the spacing and to say how many samples
must be held at the edge, and the second run stopped 30. Of the two left, parts of a
count dropped after the shift are seen by the pinned seeds alone, and a sum cut to 32 bits
needs a longer average than the check has: a test in the crate, with 4096 samples at the
end of the range, stops it.

### What the DroneID checks stop

69 faults were put into `dji-droneid-signal` one at a time, in scratch copies. The first run
had easy scenes and stopped few, since the code makes up for a great deal; the noise and the
number of levels turned over were then raised, and what had passed was tried again.

| | Faults | By a property | By the pinned seeds alone | Ran out of time | Not stopped |
|---|---|---|---|---|---|
| `code` with `droneid_levels` | 28 | 20 | 3 | 0 | 5 |
| `burst` with `droneid_samples` | 41 | 21 | 5 | 2 | 13 |

Those not stopped make the reader weaker and not wrong: fewer rounds, closing bits read
badly, a path smoothed too much or too little, a start tried in fewer places. The crate's own
tests, with echoes and noise up to the limit, are what holds those: they stopped 59 of 67.

### What the `two_nodes` check stops

49 faults were put into `node` one at a time (a question too early, too late or never;
waits that do not double, or double without end; the time of the next thing to do taken
from the records alone, or from the later of the two; an answer for another life, or with
the wrong time in it; a wrong answer believed; a peer that started again not asked; a
noise floor taken for a span; a span told too early, too late, twice or never; the oldest
not making room, or the newest; a count left out; an own record not kept for a peer, or
compared on another clock), in scratch copies. The first run stopped 41, nine of them only
by the test that pins the seeds: the check held what was proposed to the air and counted
the spans, and did not say what should become of each. With a second account of every
span, every proposal and the time a node says it is next due, and five seeds, all 49 were
stopped, each by a stated property.

Four more were put into the rule that lets a record state no common time. Each was stopped
by a stated property of this check or of `node_exchange`; neither check stops all four.

### What the `peer_clock` check stops

67 faults were put into `clocks` one at a time (a drift left out, on one side or in one
direction; time on the way halved, as if it were the same both ways, or the time the peer
had the question not taken off; a rounding, or the fraction a reading drops; an answer
used twice, or for another question, node or life; what was known before thrown away, kept
without its drift, or taken as it was; a disagreement not said; a record's own error left
out; a place before the clock began), in scratch copies. The first run stopped 64, thirteen
of them only by the test that pins the seeds: the check held a place to the truth and asked
only that it be not much wider than needed. With a second account of every answer and place,
all 67 were stopped, each by a stated property.

### What the `heard_by_both` check stops

61 faults were put into `together` one at a time (an uncertainty left out, or the larger
taken for the sum; an overlap longer than either window; a pause not counted, or the
rounding of a share; a share not measured taken as sure; frequencies that only touch, or
have half in common, taken to match; a window let go in silence; series of two receivers,
two frequencies or two times run together; a proposal too early, or made again; the wrong
record or level named), in scratch copies. The first run stopped 53, one of them only by
the test that pins the seeds. Two of the eight left showed a condition that could never
matter, which was taken out of the module. The rest showed a check too narrow: a
time asked for that no pair met exactly, records it did not hold a proposal to, windows
met out of their turn, and one node's frequencies slipping while the other's stay. With
those added, and the faults for the changed line written anew, the list had 60; all were
run again and stopped, each by a stated property.

### What the `node_exchange` check stops

75 faults were put into `node-exchange` one at a time (a field written or read wrongly, or
a value that cannot be let through; a record overwritten too early or not counted; a wait
that does not double, or doubles without end; more frames than allowed to a peer that does
not answer, or fewer to one that does; an answer of another node, of another epoch or for
what was never sent believed; an old epoch taken, a gap not counted or counted twice; a
time limit off by one or without its bound; a peer's allowance not spent or without a
most), in scratch copies. The first run stopped 74, one of them only by the test that pins
the seeds. Frames longer than a record and an exact account of how far the sending side
has got were added and all 75 run again: 74, each by a stated property. The one left, a
span with a flag no span has, had been stopped by chance before; it has a seed now and was
stopped when put in again.

Two times were added to a record later, with six more faults for them. The check did not
stop two, a window that ends after the end of either counter; a seed and a stricter
question were added, and all 6 were stopped. So were the 74 of the first list that still
applied; the other is one of the six. Five more runs of 60 s,
2,664,706 in all, found no crash.

### What the `band_lookup` check stops

27 faults were put into `band-plan` one at a time (an upper edge taken from the cut lower
one, or half a hertz off, or run round the end; a span on an edge taken as over it, at
either edge, or over it as in it; the widest band first, a band of the same width left
out or given twice; a lookup that ends early; a band that only touches a span met; a
stated frequency on a span's edge left out; a frequency printed without its zeros), in
scratch copies. All 27 were stopped, every one by a stated property. The first run
stopped 25: no span ended exactly on a stated frequency. Spans that do, and three seeds,
were added, and all 27 were run again.

### What the `graph_ledger` check stops

62 faults were put into `rf-graph-cost` one at a time (a quota let past by one, or not
checked; another's edge taken at a quota; a refusal that is not counted, or has another
reason; the newest edge pushed out and not the oldest; an edge past its window renewed,
or one inside it swept; a count or a time not renewed; a reference not counted or not
given back; a node charged to nobody, or kept without an edge; an edge or a node found by
half its name; a hole left in a set; the class of a hypothesis; a write left out of a
record, or of another kind), in scratch copies, with this check's seeds, mutations and
random bytes run after each. All 62 were stopped, every one by a stated property.

The first run stopped 60. Two got through: no two edges of different kinds were ever
written between the same nodes, and nothing held that want of a place is said before the
edge quota. A second kind of edge, two seeds and that statement were added, and all 62
were run again for the figures above. The statement was too strict at first, and random
bytes said so: with one place left and two new nodes, each node has room by itself.

### What the `airtime_meter` check stops

40 faults were put into the meter one at a time (a bin that reaches over a slice's edge
taken as in it, on either side, or one that ends on the edge left out; the lower edge of
bin 0 taken at its centre or a half hertz off; only the first or the last bin of a slice
looked at; a slice without a whole bin that ends the list; a spectrum of another length
let in; the limit without the threshold, or held at the highest level; on air only above
the limit, or only when every bin is; a share before a floor, over a floor that moved,
or over frames that are not the ones counted; a share raised and not cut; a count that
is not cleared; the floor of the first window kept), with this crate's tests run after
each. 39 were stopped, every one of them by a stated property. One changes nothing: not
counting frames before there is a floor, when no share is given anyway.

The first run stopped 37, all by a property. Two got through: a bin of no width was only
tried where no slice holds it, and the slices were only given in an order in which the
one that holds a bin comes first. A property for each was added, and all 40 were run
again for the figures above.

### What the `airtime` check stops

45 faults were put into `slice-airtime`'s tally one at a time (a span read from its centre
and not its edge; a window of no length, or longer than a part, let in; a share above
the whole let in; a reading from an older boot counted; a restart that keeps the old
sum; a window counted twice, or counted though it began inside the last; the hour kept
in 60 parts; parts not cleared as time passes; a share raised to a whole microsecond
and not cut; above said at the limit and not past the factor; no longer said too early
or too late; a count left out), with this crate's tests run after each. 44 were stopped,
every one of them by a stated property and not only by the pinned figures. One changes
nothing: a restart taken for any other boot and not only a later one, where the rule
before it has already taken the earlier ones.

The first run stopped 41, 40 of them by a property. Three got through: no window was
a length whose share is not a whole microsecond, no life came back to exactly the
limit, and none stood between the limit and the factor times it. One was stopped only
by the pinned figures: the whole slice in kilohertz read as hertz. A window of 1 999 µs,
two seeds and a statement of what a whole slice covers were added, and all 45 were run
again for the figures above.

### What the `clock_life` check stops

43 faults were put into `evidence-time`, one at a time: the drift taken over less, rounded
down or without the slow oscillator's share; the timing error left out of a bound; a time
that wraps where it should stop; an interval for a stamp with no bound; an order said at
a touching edge; the shared stretch or an overlap made wider or narrower; an estimate
with no bound given one; a reading with no bound or no authentication moving a clock
that has one; the test for two readings being apart loosened or tightened; the bound
after a disagreement holding only one side; a reading no better taken; a step at the
limit refused; a count left out; the first of the faults being the defect above, put
back.

| | Faults |
|---|---|
| A test of this crate failed | 43 |
| of those, a stated property failed (on seeds, on mutations or on random bytes) | 42 |
| of those, only the test that pins the twenty-two seeds | 1 |
| Nothing here failed | 0 |

The first run stopped 39, 38 of them by a property. For three of the four it missed a
property was added (the stretch two moments may share is all their intervals share and
no more; two things were not both there for longer than either can have lasted, and a
thing is there with itself for as long as it lasted), and for the fourth a seed whose
bound is exactly the limit. The four were then put in again one at a time, and each is
stopped by a property. The one that only the pinned seeds stop rounds the drift down
where the crate rounds it up: in this check's world every time is a whole number of
microseconds, and there rounding down is still enough.

### What the `track_pair` check stops

32 faults were put into `track-check`: a place off the globe let through, an angle or
its half taken for the other, π or the radius raised, a sine or a cosine replaced by
something above it or by less of its sum, the long way round, the hemisphere left out
of a difference, the root of a sum of squares replaced, an error taken off once or not
at all, a unit of speed changed, the speed rounded up or let wrap, the limit met taken
for the limit passed.

| | Faults |
|---|---|
| A test of this crate failed | 32 |
| of those, a stated property failed (on seeds, on mutations or on random bytes) | 28 |
| of those, only the test that pins the twenty-four seeds | 4 |
| Nothing here failed | 0 |

The four that only the pinned seeds stop: a cosine cut down to two terms and the larger
of two parts taken for the root of their squares, which lower the distance and so
break no promise, only make it worth less; the two parts added, which stays under the
way the check measures against (along a meridian and then a parallel is that sum); and
the radius raised, since the check measures on the crate's own sphere.

### What the `navigation_health` check stops

42 faults were put into `navigation-health` one at a time, in scratch copies: a field read
from another place, a limit moved by one, a stretch that is not broken, and the like. The
crate's own tests stopped 41 of them, and the 21 seeds of this check 27; between them they
stopped all (before the F10's message was added). The seeds make no message of a wrong length, and choose no carrier on the edge
of its range, so those faults are left to the crate's tests. On a first pass 4 of the 42 were stopped
by neither, a payload longer than its message among them; the tests for them were added then.

Of 18 more, put into the reading of the F10's message, its requests and the recorder, 17 are
stopped. The last moves a length limit by one where the next check refuses the same message.

### What the `burst_list` check stops, and what it does not

57 faults were put into `burst-sorter`, one at a time (a threshold moved, a condition
dropped or turned round, a pass left out), and this crate's tests were run on each with a
tenth of the usual mutations:

| | Faults |
|---|---|
| A test of this crate failed | 26 |
| of those, only the test that pins the twelve seeds | 21 |
| of those, the stated properties too (on seeds or on mutations) | 5 |
| Nothing here failed | 31 |

The 31 move a decision about which emitter a burst belongs to: the properties say
what a sorted list must look like, not which sorting is right. `burst-sorter`'s own tests,
with `rf-correlate`'s and `spectrum-ingest`'s scenes, stop all 57. So this check is for
what those tests do not try: lists nobody thought of, which must still come out as a
sorted list and never stop the code.

Limits:

- A pass means no input tried broke a stated property. It is not a proof.
- It says nothing about a real signal: whether a real aircraft's frames decode correctly is
  a question for a capture, and there is none.
- A property not stated is not checked. The checks do not model what a track should hold
  after a given sequence; the unit tests of `rid-ingest` do that for the cases they cover.
- The code that reads bytes from the air, from the wired link to a sensor unit or
  from a ship or aircraft receiver is covered, with the count made from the first and the node's path from a sensor's record to
  an event. Of the
  Layer-3 crates, which take numbers a local front end measured and not bytes a sender
  chose, the sorter and the two detectors of hoppers have a check on a list of bursts,
  the path from spectra to events one on frames of levels, and the correlator one on
  steps told to it, and the reader of a recording with the step from samples to spectra
  one on a recording's bytes, and the position arithmetic one on scenes. The rules for
  which image a unit starts, with their store, have one on a unit's life, and the track
  check one on a pair of reports.
- `track_pair` holds the distance under a way between the two places that it works out
  itself, on the same low sphere and with the crate's own radius: it says the arithmetic
  never goes above that, and on a meridian or the equator that it is the chord. It does
  not say the sphere is the earth, and it says nothing of which reports are paired or of
  what a limit should be.
- `airtime` keeps three of the plan's slices and one repeating pattern that is truly on
  air in all of them, so every true share comes from a formula. Its second count follows
  the rules the crate states for which windows count, so it would agree with a rule that
  is itself mistaken; the promise that the sum is never too high is checked against the
  world and not against that count. It hands the tally only readings that are true or
  state less: what a detector that over-reads does to the sum is outside it, as it is
  outside the crate's promise. The detector is not in it, and the meter has a check of
  its own.
- `node_exchange` has two nodes and a link that are made up, and no channel: that a datagram
  comes from the peer it is said to come from is taken as given, and so is that a node
  which forgot where it stood hears nothing that was sent before.
- `node_restarts` has a store that is two arrays. A cut write there is a first part of the
  new bytes over the old, and a lost copy is zeros, ones or one bit: what a flash part
  does when its power goes is not in it. The node that loses its power has one peer, and
  the other node keeps nothing and never forgets. When the power goes before an enrolment
  is kept, the check enrols again, as the crate asks of its caller. Its places are arrays
  too, never damaged once written. A write that does not read back is one bit turned in a
  place, or one bit left by an erasure; a copy of the store that does not read back is not
  in it. A peer withdrawn, an enrolment refused because no epoch is left, and
  the time the node says it is next due, are not in it. Records measured and not yet sent
  are lost with the power, as the crate says.
- `tracks_several` has reports that are made up, sixteen senders and a table of six
  places. Its second account is written from the same rules as the crate, by the same
  hand, so a rule both have wrong is outside it; the verdict on each pair is the crate's
  own, which `track_pair` holds. Tables of other sizes, and keys that collide because
  the caller made them so, are not in it.
- `channel_change` reads its second account back from the list of shares, with no state
  of its own but what stands for each channel; the rules are still written by the same
  hand. The shares are made up, a few set-ups are tried, and the clock of each channel is
  its own, as it is for shares that crossed a link. What a set share or time is worth
  against a real band is not in it.
- `channel_occupancy` has readings that are made up. Its second account is written from
  the same rules as the crate, by the same hand, so a rule both have wrong is outside it.
  It knows nothing of a radio: what a part reports, how its levels behave and how long a
  dwell has to be are not in it. The set-up is one of a few, always whole.
- `station_peers` has the same arrays for a store, and peers that are a count of records
  and nothing more: they keep no buffer, hear no answer and never lie. Nothing the node
  measures itself is in it, nor a link that reorders more than the check asks for. A
  record of a peer that is not enrolled is only said not to be taken. When both copies
  are lost every peer is enrolled anew under its next epoch, as the crate asks of its
  caller. Three peers and six places are small numbers chosen so that places run out.
- `two_nodes` has two nodes of the same code, so a mistake both share in how they read a
  record is outside it; `node_exchange` holds the record to a second account. Its air is in
  steps of 10 ms and its oscillators keep one rate for a whole run, at the most that is
  stated or at none. The peer that lies is in one slot of one node. A third honest node is
  not in it, and neither is a node with more peers than slots.
- `peer_clock` has two oscillators that are made up and stay within what is stated, and
  peers whose clock readings are taken when the module says they must be. How far a real
  oscillator drifts, and how late a real node reads its clock, is not in it.
- `heard_by_both` has air that is made up, in steps of 10 ms, with emitters that pause once
  a second or not at all, and clocks that stay within what they say. Once
  more series are open than there is room for, it holds a proposal only to the time that
  was truly spent at once and no longer to a second account. Two emitters on the same
  frequencies, one near each node, are in it and give the same proposal, as the module says.
- `band_lookup` holds the lookups to the table and says nothing about the table: whether an
  edge is the one its source states is `band-plan`'s own tests and a person's reading.
- `graph_ledger` never lets time run backwards, sets each writer's quota once, and uses
  tables of 16 and 64 places where the graph's have thousands. With 64 it cannot tell
  which sixteen edges were in reach of a write, so "the least recently seen" is held only
  with 16. It says nothing about the real table, which is other code.
- `airtime_meter` hands the meter window reports made here and not by the detector, so
  a floor the detector gets wrong is outside it. At most one bin in each slice is loud in
  a frame, and noise is a flat level 2 dB under the limit. Its four sets of spectra are
  fixed, of 30 to 80 bins.
- `clock_life` keeps one clock in one made-up world: an oscillator whose rate changes
  only between the steps of a life and never by more than was stated, readings from a
  table of eight bounds, moments from a table of eight advances. It holds the crate to
  what it says the bound rests on and says nothing of whether a real oscillator, source
  or timing meets that; two clocks are never compared with each other here (the crate's
  own tests do that); and after an untrue reading is taken unnoticed it asks nothing of
  the bounds until a true one is taken, as the crate promises nothing there.
- `update_store` follows one careful unit: it reads back what it wrote, erases a copy
  that is neither whole nor erased before writing there, and loses power only during a
  write. It says nothing of a store that loses a copy, decays, is written by something
  else or reports a write that did not happen, where `sensor-update` promises nothing;
  its verifier is a flag in the input; and no part, processor or image is in it.
- `emitter_area` works its arrivals out from one place, a straight path and clocks
  inside their bounds: the conditions under which the crate promises anything. It says
  the promises hold there. It says nothing about a reflection, two emitters taken for
  one or a bound stated too small, where the crate promises nothing; and its antennas
  are off their places along one axis only.
- `iq_samples` checks the books a recording's report keeps and that the transform's
  levels stay in range. It does not say a level is right: that a tone lands in its bin
  at its level is `iq-spectrum`'s own tests, against a transform computed in floating
  point. Its frames are 16 samples long, where a receiver's would be hundreds or
  thousands.
- `correlate` tells the correlator made-up firings: four packet intervals, two bands,
  four receivers, eight bounds. It says every hypothesis is well formed, rests on what
  it names and does not depend on the clock's origin or a receiver's number; it does not
  say a hypothesis is true, and 8 of 32 faults that change which one is formed are
  stopped only by the pinned seeds.
- `spectra` builds its frames from four rectangular emitters over a flat floor with a
  little noise. That is far from every spectrum a receiver can give: no sloping filter,
  no spur, no fading, no level outside -915 to +315 tenths of a decibel before the
  40 dB. It says the pipeline keeps its books and does not depend on the clock's origin
  or the levels' reference; it does not say a rule fires when it should.
- `burst_list` says a sorted list is well formed and stays so when moved in time and
  frequency. It does not say the sorting is right: 31 of 57 faults put into the sorter
  pass it (above).
- `ais_line` checks the reader of a line and of a report. It does not check that a field
  sits where the layout puts it: the unit tests of `ais-decoder` do that, against four
  published lines and against lines built from the layout.
- `adsb_frame` likewise checks ranges and refusals, not where a field sits or whether a
  place is the right one: the unit tests of `adsb-decoder` do that against an encoder of
  their own. A fuzzer cannot find a 24-bit parity, so the check puts the right one in;
  the reading of a frame as received is checked too, but nearly every such frame is
  refused for its parity.
- `aircraft_samples` makes its frames from the description of the signal, with square
  pulses and a noise spread evenly. No receiver's filter, no echo and no other signal is
  in it, and it says nothing of how weak a frame can be read.
- `channel_cut` holds the filter to its own arithmetic at four places of the band. How much
  passes at any other place is a test of `iq-spectrum`, against the formula.
- `droneid_samples` puts one burst on air with even noise and no echo; the crate's tests have
  echoes, several bursts and bell-shaped noise. It makes the burst with `iq-spectrum`'s
  transform, which the reader uses too, so a fault there would not show. Some 90 runs a
  second is few.
- `droneid_levels` promises a frame with 1002 levels turned over beside 2040 taken away. Of
  4000 such frames none was lost at 1200 either, 7 at 1320 and 557 at 1440.
- `ship_samples` turns its carrier in even steps, without the filter a sender has; the
  tests of `ais-decoder` have that filter. A message is taken to be read wrongly by no
  place or offset whose check sequence then holds by chance, which one in 65 536 would.
- The CI job that runs `tools/fuzz/run.sh` starts on changes under `tools/fuzz/` and the
  kernel; a change to `os/rf` alone does not start it. The fixed-seed tests above run on
  every `os/rf` change.
