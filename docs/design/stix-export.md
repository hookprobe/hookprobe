# The timeline's STIX 2.1 export

- **Status:** Implemented in `os/mission-control` (`store/stix.ts`, `TimelineApp.tsx`), 2027-01-01. Not tried on a device.
- **Decided by the operator, 2027-01-01:** the mapping below; addresses only; one place, the timeline's format picker;
  and, after the run against the official schemas, that an incident stays an `incident`.
- **Rests on:** ADR 0089 D1, "Storage is the device's own format; STIX and OCSF are export formats only."

## What it is for

STIX 2.1 is the OASIS standard for handing threat information to somebody else: a CERT, an MSSP, or a tool that reads
STIX. The timeline (`/observe/events`) had three formats: CSV, JSON in the page's own shape, and print. STIX 2.1 is the
fourth. It does not replace them. It is for incidents and detections, and the other events of the timeline are not in it.

For alerts that go to a log server the device has its own route: it sends them as OCSF or as RFC 5424 (`siem.rs`).
That is a stream from the device. This is a file that the owner saves in the browser.

## Which record becomes which object

| Record | STIX 2.1 object | What it carries |
|---|---|---|
| The device that exports | `identity`, class `system` | Named "HookProbe OS device". It is `created_by_ref` of every other object |
| A detection: what was seen | `observed-data` → `network-traffic` → `ipv4-addr` / `ipv6-addr` | The time of the record as `first_observed` and `last_observed`, `number_observed` 1, both addresses, the destination port; the protocol and the source port only when the device names them |
| A detection: which rule it was | on that `observed-data`: two `external_references`, `labels`, `confidence` | The rule's number and words (`HookProbe OS rule`), the device's own id of the record (`HookProbe OS record`), the category and `severity-…` as labels, the confidence as 0 to 100 |
| A detection whose rule names a MITRE technique | `attack-pattern` + `sighting` | One `attack-pattern` per technique, with the `mitre-attack` reference. The `sighting` says: this device saw it once at that time, and points to the `observed-data` |
| An incident | `incident` + one `relationship` (`related-to`) per detection | The device's title as `name`. The priority, the status, how many detections the device counts and how many are in the file as `description` |

An `incident` is a stub in STIX 2.1: it has a name and a description and nothing else. It is used because it is the
device's own word. Priority and status have no field there, so they are text.

A rule is not written as a STIX `indicator`. An indicator needs the rule's pattern, and the device does not give the
text of a rule. So the rule is a reference, and only its technique is an object.

## What is never in the file

- **A record without a real time.** STIX needs a UTC time. A record from before the device's clock was set has none,
  so it is left out and counted. The kernel's RFC 5424 export does the like: it writes no time then (`siem.rs`).
- **A detection that names no address at all**, such as a radio event. There is no traffic to write. Left out and counted.
- **A number that stands for an IPv6 source.** The device keeps sources as IPv4 numbers and uses 240.0.0.0/5 and
  248.0.0.0/5 for IPv6 sources (`srckey.rs`, `store/sourceName.ts`). Nobody has such an address. The traffic then has a
  destination only, and an incident's title that holds the number says it in words.
- **A device's name and its hardware address.** The file is made to leave the house. It holds addresses only.
- **What the page concluded by itself.** A join that the device did not record (a detection to a connection, a name
  by a lease) is Inferred in ADR 0089. None is written, so nothing inferred can be read as observed.
- **Other events**, such as "New device joined". They stay in CSV and JSON.
- **Custom properties and extensions.** None.
- **Sample data.** With no device answering, the format is not offered.
- **A value that is not what it should be.** The device writes addresses, ports and times only. Should a text that is
  no address, a port outside 1 to 65535 or a time that no date can hold ever arrive, it is not written, and the record
  counts as without an address or without a time. So no file holds an object that the standard refuses.

## Which records

The file holds what the rows shown stand for, after the category, the period and the search:

- an incident that has a row;
- every held detection from the source of such an incident;
- for a row of a detection: every held detection of that rule and that source. The timeline shows one line for them.

The device keeps its newest detections only. When it counts more for an incident than it holds, the incident's
description says both numbers.

## Ids and times

- An address and a traffic object get the id that the standard derives from their values: UUID version 5 in the
  namespace `00abedb4-aa42-466c-9c01-fed23315a9b7`, over the id-contributing properties as JSON with sorted keys. Two
  files, and two devices, name one address alike. The rule was read in the OASIS library (`cti-python-stix2`,
  `base.py` and `v21/observables.py`), and the page's code gives the id that the library's own test expects for its
  registry-key example.
- Every other object gets a new random id (UUID version 4) in each file. So a second export of the same detection is
  a second object. The device's own id of the record is in its references, for a reader who wants to match them.
  An id that stays the same would need an identity of the device that the page can read, and a `created` time that
  never changes. Neither is there today.
- `created` and `modified` are the time of the record; for the device and a technique, the time of the export.
- The page has its own SHA-1 for the ids. The browser's is not there on plain HTTP, and the unit tests need the same.

## What it costs

The export reads nothing from the device: it uses the incidents and detections that the timeline already holds. The
builder is part of the timeline's own code. Fetching it only with the first export was tried and cost about 1,200
bytes more: the code that fetches a part later is larger than what it would save. As built, the embedded page grows
by 2,680 bytes, compressed.

## Checked

- 12 unit tests (`tests/unit/stix.test.ts`): the hash against Node's own for 11 lengths, the two kinds of id against
  known values, the required properties of every object, every reference leading to an object in the file, each rule
  of "never in the file", and the values that are not written.
- 28 browser checks (`tests/ui/specs/timeline-stix.mjs`) against made-up answers of a device: the saved file is read
  and checked, with a named laptop, an IPv6-only device, a radio event and a record from before the clock was set.

## Checked against the official schemas, 2027-01-01

The 57 JSON schema files of `oasis-open/cti-stix2-json-schemas` (commit `9af1db41`, BSD-3-Clause) were fetched into a
scratch folder, not into this repository, and run with the Ajv that the project already has (JSON Schema 2020-12).

| What was checked | Result |
|---|---|
| A file saved from the browser: 42 objects of all nine types, with IPv6, ICMP, a stand-in source, a radio event and a record from before the clock was set | Every object passes the schema of its own type |
| Twelve copies of that file, each broken in one place on purpose | All twelve are refused |
| 1,181 files from the builder, 42,151 objects, from made-up records; half of them with values that should never arrive | Every object passes; every reference leads to an object; no id is used twice |
| 9,200 IPv6 address objects among them, from every way of writing such an address | What the builder takes for an address, the official pattern takes too |

**What the check found, and what was done.**

1. The builder wrote any text it was given as an address. A text that is none made an object that the standard
   refuses. The device does not write such a text today. The builder now writes an address, a port and a time only
   when it is one (see "What is never in the file").
2. **The official schema of the wrapper, `bundle.json`, refuses every file that holds an `incident`.** It lists the
   object types it takes, and five of the standard's own are not in the list: `grouping`, `incident`, `location`,
   `note`, `opinion`. Its rule for a type it does not list asks for "exactly one of" the object's core and the
   observable's core, and every object passes both, because the observable's core asks for `type` and `id` only. A
   bundle with nothing but a plain incident is refused the same way. So this is a gap in that schema file, not a
   fault of the export.
   - The OASIS validator program (`cti-stix-validator`, `validator.py`) sets that list aside and checks each object
     against the schema of its own type. The check here does the same, and that is the result in the table.
   - Without its incidents and their links, the file passes `bundle.json` as it stands.
   - Tried in the scratch folder: written as a `report`, the incidents pass `bundle.json` too; written as a
     `grouping`, they do not. A report means a published piece of intelligence, and it needs at least one object, so
     an incident none of whose detections the device still holds could not be written.
   - The operator decided to keep `incident`: it is the standard's object for an incident.

## Not checked

- The OASIS validator program itself was not run: it is a Python package that is not installed. It also checks the
  standard's "should" rules, which a schema cannot.
- No tool that reads STIX has loaded a file.
- Not tried on a device.
- The schema run is not a gate. It would need the 57 files, a third party's, in this repository.

## Open

1. The word for the export in the brand's claims, and the schema run as a gate.
2. The same export on the incident page, for one incident.
3. Ids that stay the same from one export to the next.
4. The kernel writes its own number for an IPv6 source into an incident's title as if it were an address
   (`render_incidents`, `mcstate.rs`). The pages show the title as it comes. The export says it in words.
