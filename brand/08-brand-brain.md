<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# The brand brain

What HookProbe knows about itself, in a form that a person can read and a program can check. The decision behind it is
[ADR 0091](../docs/adr/0091-brand-brain.md). Claims and assets are kept here. Productions and pages are kept in the website's private repository, and checked by the same code.

## Where to look

| You want to know | Read | State |
|---|---|---|
| Mission, audience, messages, approved descriptions | [Strategy](01-strategy.md), from `rules.json` | Exists |
| How to say it, names, banned words | [Voice](02-voice.md), from `rules.json` | Exists |
| How it looks | [`DESIGN.md`](../DESIGN.md), from `tokens.json` | Exists |
| Whether it is true | [`records/claims/`](records/claims/), as a table in [Voice](02-voice.md) | Exists |
| Whether we may use this file | [`records/assets/`](records/assets/), as tables in [Applications](04-applications.md); the logo files are in [`assets.json`](assets.json) | Exists |
| How we show it in a moving picture | [`records/techniques/`](records/techniques/) and [`records/references/`](records/references/), as tables in [The motion library](11-motion-library.md) | Format and check exist; ten techniques are approved |
| Where we speak in public | [`channels.json`](channels.json) | Exists |
| Who made it, with whom and when | Production records, in the website's private repository | Format and check exist |
| What a page is for | Page records, in the website's private repository | Format and check exist |

If two sources disagree about the product, the code and its tests win. Then correct the other one.

## Rules for every record

- One record is one JSON file. Its name is its id: `records/claims/port-scan-detection.json`.
- The id never changes and is never used again.
- Write only what a program cannot work out. Size, dimensions and checksum come from the file. Author, dates and history come from git.
- A record that needs a private fact lives in the private repository. Nothing here names a person, a place or a price.

### States

| State | Means | Who sets it |
|---|---|---|
| `draft` | Being made | Anyone, a run included |
| `review` | Ready for a person to look at | Anyone, a run included |
| `approved` | May be used. `approval` names the pull request and holds the `seal` of what was approved | The approver |
| `published` | In use in public. `published` says where and since when | The publisher |
| `archived` | No longer used. Kept | The owner |
| `rejected` | Not to be proposed again. `reason` says why | The approver |
| `restricted` | May be used only as `restriction` says | The approver |
| `superseded` | Replaced. `supersededBy` names the new record, which is approved | The owner |

An approved record never goes back to `draft`. A change is a new record. The `seal` holds this: it is made from the sentence and its status, so a later
edit of either fails the check. For an asset it is made from the file and its rights. The check prints the seal when it is missing. A record that nobody may use any more needs no proof.

## Claims

A claim is one sentence that we may say in public.

```json
{
  "id": "brute-force-detection",
  "state": "review",
  "claim": "HookProbe OS notices repeated login attempts on a service.",
  "status": "Proven on hardware",
  "evidence": [{"file": "docs/design/metal-evidence/20261108-lan-client-ja4.md", "ref": "rule 124 brute force: 30 attempts", "shows": "hardware"}],
  "checked": "2026-12-28",
  "never": ["stops every brute-force attack"],
  "about": "HookProbe OS"
}
```

| Field | Rule |
|---|---|
| `claim` | One sentence of at most 25 words, in our words, true today. It may not hold a banned word |
| `status` | One of those in the [claim table](02-voice.md) |
| `evidence` | At least one file in this repository. `ref` is text that stands on one line of it. `shows` is one of the kinds in the table below |
| `checked` | The day somebody last compared the claim with its evidence. After 90 days it is listed as due. It is no approval |
| `never` | Stronger wordings that people reach for and that are not true. At least one |
| `about` | A name from `terms` in `rules.json`; for a fact about somebody else, their name |
| `link` | Only for a fact about somebody else: the https address of the page of theirs that says it |

What each kind of proof is, and which status it carries:

| `shows` | Where it is | Enough for |
|---|---|---|
| `hardware` | The written record of a run on the device, in `docs/design/metal-evidence/` | Proven on hardware |
| `qemu` | A test that runs, in `os/kernel/validate.sh` or `os/kernel/tools/` | Tested in QEMU |
| `code` | A line in `os/` | Built, not proven |
| `plan` | The README or a document in `docs/` | Planned. The sentence then says "planned" |
| `source` | A note in `docs/research/` that says what the other side's own page states | Read at the source |

A self-test that runs on the device with made-up input is no run on the device: real traffic, or a real operation, must have passed. A person checks that.

`python3 tools/brand/records.py` checks the records, and gate g0 runs the same check (rules K2 and K3). It fails when a proof is moved, renamed or
reports a failure, so whoever changes a test learns which public sentence stood on it. `--due` lists the records to look at again.

**A fact about a competitor** is a claim too. It says what they say about themselves, in plain words, without praise and without a sting. It has a `link` and the status "Read at the
source", and it is due after 30 days. `pages.py --publish` refuses a page that states one past its day.

## Assets

An asset is a file that we use again: a picture, a diagram, an animation, a template, a screenshot, a photo, a video, a sound, a font.

```json
{
  "id": "architecture-diagram",
  "state": "review",
  "name": "The parts of HookProbe OS and how they connect",
  "kind": "diagram",
  "file": "assets/hookprobe-os-architecture.svg",
  "for": "README, the section on the architecture",
  "rights": {"owner": "HookProbe", "licence": "LicenseRef-HookProbe-HRL-1.0", "source": "Drawn as code for the README, 2026-11-08"},
  "claims": ["runs-without-linux", "no-account-no-cloud", "console-on-the-device"],
  "review": "2027-06-28"
}
```

| Field | Rule |
|---|---|
| `kind` | `logo`, `icon`, `font`, `picture`, `photo`, `screenshot`, `diagram`, `video`, `sound`, `animation`, `slides`, `document`, `print`, `component`, `template` |
| `file` | A path in the repository. A master over 5 MB goes to the storage that [ADR 0091](../docs/adr/0091-brand-brain.md) names in point 4; a record cannot point there yet |
| `for` | Where it is used, in a few words |
| `rights` | `owner`, `licence` and `source`. `HookProbe` means that it is ours; [`LICENSING.md`](../LICENSING.md) names the copyright holder. What belongs to others has their licence, and `source` gives its https address. A picture made with a model says so in `source`. A photo of a person needs `consent`, and lives in the private repository |
| `claims` | The ids of the claims it states |
| `review` | The day somebody looks at it again, or the day a licence ends |
| `sha256` | Only for a bitmap, which the check cannot read: the checksum of what a person looked at |

- **Every picture and template has a record.** That covers `assets/`, `docs/` and `brand/templates/`, without the dated records (rule P2).
- **Unknown rights are left out, not guessed.** Then the record can be in `review`, and cannot be `approved`, `published` or `restricted`.
- **The seal of an asset** is made from the file name, the rights and the checksum. A new version of a bitmap is a new record. The gate reads an
  SVG or a template on every change, so a change to one needs no new record.
- **What is replaced leads on.** `supersededBy` names what to take, and the check fails on a page that still shows the old one.
- **A claim that ends is found.** If an asset states a claim that may not be used any more, the check names the asset.
- **A generated file has no record of its own.** The logo files, the pictures made from briefs and the files in `brand/dist/` follow their source.
- **Not here:** the board pictures in `hardware/`. The design scripts make them, and [`hardware/README.md`](../hardware/README.md) gives their licence.

## Techniques and references

A technique is a way of moving that says something; a reference is somebody else's work that we learned from. Their fields and states are in [The motion library](11-motion-library.md#states). They
follow the rules above, with two differences: they have states of their own, and a technique carries a fingerprint of the code that drew its example (rule A2).

## Productions

A production is the work that makes assets: a product video, a photo day, a launch, an event stand. An asset is what comes out.

```json
{
  "id": "pin-and-card",
  "state": "review",
  "stage": "pre-production",
  "brief": {"objective": "People we meet remember the name", "audience": "People at events", "message": "brand line", "claims": []},
  "deliverables": [{"what": "Card for the pin, front and back", "asset": "pin-card", "due": "2027-01-31"}],
  "roles": {"owner": "brand-manager", "approver": "operator"},
  "sets": [{"id": "desk", "template": "table-top", "place": "studio", "scenes": ["pin-in-hand"]}],
  "scenes": [{"id": "pin-in-hand", "shots": ["s1"]}],
  "shots": [{"id": "s1", "shows": "The pin on its card, held", "equipment": ["camera-1", "softbox-1"], "status": "planned"}],
  "equipment": [{"id": "camera-1", "kind": "camera"}, {"id": "softbox-1", "kind": "light"}],
  "schedule": [{"day": "2027-01-20", "set": "desk", "call": "09:00"}],
  "decisions": [],
  "result": null
}
```

The stages run in this order: `brief`, `planning`, `pre-production`, `production`, `post-production`, `review`, `approved`, `distributed`, `archived`. A
production may go back one stage. The reason goes into `decisions`, which only grows.

- **Links hold.** A set names its scenes, a scene its shots, a shot its equipment. The check refuses a name that leads nowhere and a part that nothing uses.
- **It ends in assets.** From the stage `approved` on, the record is approved and every deliverable is an approved asset record.
- **Two people.** The owner of the work and the one who approves it are different roles.
- **Sets can be reused.** Give a set a `template` and describe the template once, in the same repository.
- **A small job stays small.** Only `brief`, `deliverables`, `roles` and `stage` are required. A social card needs no shot list.
- **It is private.** People, places, budgets and call sheets stay in the private repository, in fields of the same record.

## Pages

A page record says why a page exists. The words of the page stay in the page.

```json
{
  "id": "how-detection-works",
  "path": "/neural-kernel/",
  "state": "review",
  "purpose": "Explain how detection works, to people who will check it",
  "audience": "security engineers",
  "intent": "learn",
  "topic": "kernel-level intrusion detection",
  "claims": ["brute-force-detection"],
  "next": "/features/",
  "review": "2027-03-31"
}
```

`intent` is `learn`, `compare`, `act` or `find`. `next` is the page a reader goes to from here; leave it out when there is none. A page in `review` may state a claim in `review`; an approved
page states only approved ones. The seal holds the address, the purpose and the claims.

`python3 tools/brand/pages.py DIR --map FILE --records ROOT` reads a site as it was built. It uses no network, so save a page that a server makes into a folder first.

| Rule | It fails on |
|---|---|
| M1 | An address that vanished without leading on; a canonical address that is not the page's own; a dead internal link |
| M2 | A title or description that is missing or doubled; not exactly one main heading; structured data that cannot be read; a picture without a text alternative |
| V1 to V3 | A wrong name, a banned word, one of our lines in other words |
| K4 | A page without a record. With `--publish`: a page that is not approved, or a claim on it that is past its day |

It only reports a title over 60 characters, a description over 160, and a page that no other page links to. `--allow FILE` holds what is left today, per page; a count may only fall.
The map says which address the site has, which addresses may not vanish, which ones a server answers and where old ones lead; the fields are at the top of `pages.py`.

Two pages with the same `topic` and `intent` compete with each other. `--competing` lists them. A person decides which one stays.

## Channels

These records exist. [`channels.json`](channels.json) holds every place we appear: the pieces we make for it, our profiles with
their exact texts, and what is still open. The guide is [Everywhere people meet us](09-channels.md), and rule K1 checks it.
A profile we do not own, or cannot show that we own, gets no entry and no post.

One approved text can be adapted for each channel. The claims stay the same: an adapted text names the same claim ids and adds none.

## Roles

A role is a list of things a person may do. One person may hold several. Nobody approves their own work on a public claim, the logo or a price.

| Role | May | May not |
|---|---|---|
| Brand administrator (the operator) | Decide palette, logo, names, brand line, licence wording, prices; give roles | Skip the check |
| Brand manager | Approve texts, assets and briefs that follow the rules | Change a rule alone |
| Designer | Make and hand in assets | Approve them |
| Creative producer | Run productions, set stages | Publish |
| Content editor | Write pages, articles and posts | Approve a claim |
| Search manager | Change titles, descriptions and links; read the figures | Change a claim |
| Website administrator | Publish what is approved; roll back | Change its content |
| Reviewer, approver | Refuse; approve what the role covers | Approve their own work |
| Reader | Read | Anything else |
| Agent or factory run | Write `draft` and `review`; raise objections | Approve, publish, or change a rule |

## How it can grow

Build the right-hand column only when its trigger has happened.

| Need | Today | Trigger | Then |
|---|---|---|---|
| Many records | One file each | The check takes over five seconds | A generated index |
| Many people | GitHub roles | More than five people edit at the same time | Owners per folder |
| Languages | English only | The first approved page in a second language | `language` in a record; one record per language, linked by `translates` |
| Brand variants | None | A partner contract asks for one | A token layer on top of ours, never a copy |
| Large files | Git | The first master over 5 MB | The storage that ADR 0091 names in point 4; the record keeps the checksum |
| An editor for people who do not use git | None | Two such people work here each week | A form in the website's admin console that opens a pull request |
| Proof for an auditor | Git history and factory traces | A customer asks | An export of records with their pull requests |
| Backup | Every clone; the website's own backups | - | - |
