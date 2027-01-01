<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Everywhere people meet us

One look and one story, on a screen, on paper, on television and in a hall. The tables here are made from
[`channels.json`](channels.json). To change a size, a text or a place, change it there.

## For the factory: how to use this

| You have to | Read | Change | Prove it with | Who says yes |
|---|---|---|---|---|
| Make a picture for a post | The piece below, then [Voice](02-voice.md) | The words in `templates/social.html` | `python3 tools/brand/lint.py` | A person looks at the picture |
| Make a new kind of piece | This chapter, [`DESIGN.md`](../DESIGN.md) | An entry in `channels.json`, a section with its `id` in a template | The same; rule K1 compares the two | A person looks at it |
| Change a profile text | "Texts for our pages" below | The entry in `channels.json`, or the approved text it names | The same; K1 counts the characters | The operator, then a person pastes it |
| Make the files for our pages | "Make the files" below | Nothing | `python3 tools/brand/export.py --fonts DIR` | A person looks at them |
| Give a printer a file | Not now: paper is parked | | | The operator releases a piece first |
| Change a page of the website | [Voice](02-voice.md), [`DESIGN.md`](../DESIGN.md) | The page, in the website's repository | `python3 tools/brand/lint.py --site DIR --allow FILE`; the file lists what is left there, and a count may only fall | The operator, before it is published |
| Find what is still open | "Every place", state "Operator decides" | Nothing: write a proposal | | The operator |

A run makes and checks. It never posts, uploads, orders or sends.

## What makes it ours

1. **One idea.** A piece says one thing. If two things matter, make two pieces.
2. **Jet Black or white, and one accent.** A piece has one ground. Sunlit Clay marks one point on Jet Black. No other colour.
3. **The dot grid.** Quiet dots, and the one that is lit: the node that saw something. It is the brand line as a picture, and it has
   [one geometry](#the-dot-grid). A piece has one grid or none.
4. **The logo once.** Bottom left, or top left where the piece is read from the top. Beside our profile picture, no logo at all.
5. **The words come from us.** A headline is one of the approved lines, or one true sentence of eight words. An availability claim
   carries "pre-release".
6. **Leave room.** At least a third of every piece is empty.
7. **No second look.** A new piece starts from a template here. Nobody, and no tool that makes pictures, adds a colour, a font, a pattern
   or a version of the logo. If something is missing, write a proposal and stop: the operator decides.

## The dot grid

A brand element since 28 December 2026, approved by the operator. The values are in `channels.json`; rule K1 compares every template with them.
Outside our templates use [`dist/dot-grid.svg`](dist/dot-grid.svg).

<!-- BEGIN GENERATED:dots -->
| Part | Value | Rule |
|---|---|---|
| Distance between dots | 16 units, both ways | 1 unit is 1 px of the drawing area; a scaled piece scales all of it |
| Dot | 3 units wide | `text.on-brand-secondary` at 28 % |
| Lit dot | 8 units wide | `brand.accent`, solid. Exactly one, in the place of a dot |
| Ring | 22 units wide, line 1 | `brand.accent`. No glow, no blur, no gradient, no second ring |
| Ground | Jet Black, plain | Never on white, on a photograph or on a screen of the product |
| Clear of words and logo | 8 units at least | `export.py` measures it |
| Smallest grid | 12 dots wide, 8 high | It is a ground and never a sign: a small square of dots is the logo of somebody else |
| Way: band | A band from the left edge to the right edge | Tall pieces: a post, a story, a poster |
| Way: side | A block from the top edge to the bottom edge, at the right | Wide pieces: a cover, a thumbnail, a title |
| Way: ground | The whole ground, with a plain Jet Black box under the words | A banner that every screen cuts differently |
<!-- END GENERATED:dots -->

The ways are the only ones. The grid is never an icon, a bullet or a badge. It does not tilt, fade, bend or draw lines between the dots. It means "our network of devices", and the lit
dot means "this one saw something", so it never decorates a list, a table or a chart. In a picture it stands still. In a film and on a page it has nine movements, approved on 2026-12-30: [Motion](10-motion.md#the-movements). There a dot that lights up means "this node is watched".

## Lay out a new piece

![Five steps: measure the diagonal, leave the edge free, place the logo, set the headline, light one dot](dist/guide-layout.svg)

The diagonal of the piece sets everything, so a new format needs no new decision. The shares were measured on our approved pieces on
2026-12-29. Rule K1 compares the logo and the headline of every template with them; `export.py` counts the lines.

<!-- BEGIN GENERATED:layout -->
| Part | Share of the diagonal | Rule |
|---|---|---|
| Free edge | 5 % | On every side. More, where the platform or the knife takes more |
| Logo | 22 % wide; from 18 to 28 % | Bottom left, or top left where the piece is read from the top. Once |
| Headline | Letters of 5 % or more | Top left. One size, one colour, 4 lines at most |
<!-- END GENERATED:layout -->

- **Pieces that differ** stand under `free` in `channels.json`, each with its reason. The 5 % edge is for a new format: a piece in the tables keeps the edge that its row gives.
- **A picture and words stand side by side.** The words and the logo stand on Jet Black or white, never on the picture. If there is no room, crop the picture and keep
  what matters in it. Over film, the words stand in a plain Jet Black box, like the [name line](templates/video.html#lower-third). No gradient and no shadow helps them.

## The pieces

**Online comes first.** The pieces for paper and events are designed and parked. `export.py` makes them only when they are named, and the
file then says `not-for-print`. The operator releases a piece by taking `parked` out of its entry, after its facts and its proof are checked.

A size is the finished size. The free edge holds no word and no logo: a platform, a frame or a knife may take it.

<!-- BEGIN GENERATED:pieces -->
| Piece | For | Finished size | Free edge: top, right, bottom, left | Keep in mind |
|---|---|---|---|---|
| [`profile-picture`](templates/social.html#profile-picture) | Profile picture on every platform | 800 × 800 px | 120 120 120 120 | The emblem alone. It stays clear of the round crop |
| [`linkedin-cover`](templates/social.html#linkedin-cover) | LinkedIn company page, top picture | 1128 × 191 px | 24 32 24 288 | No logo: the profile picture beside it is the logo. The left part lies under it |
| [`youtube-banner`](templates/social.html#youtube-banner) | YouTube channel banner | 2560 × 1440 px | 551 662 551 663 | Words only in the middle: phones show nothing else, a television shows all of it |
| [`post`](templates/social.html#post) | A post on LinkedIn or Instagram: one line | 1080 × 1350 px | 96 96 96 96 | One true thing. The profile grid cuts a little off, so nothing stands at the edge |
| [`post-number`](templates/social.html#post-number) | A post that shows one number | 1080 × 1350 px | 96 96 96 96 | The number, what it counts, and where it can be checked |
| [`story`](templates/social.html#story) | Instagram story, cover of a reel or a short | 1080 × 1920 px | 270 96 380 96 | The app lays its own buttons over the top and the bottom |
| [`video-thumbnail`](templates/social.html#video-thumbnail) | Thumbnail of a video | 3840 × 2160 px | 192 192 192 192 | Five words at most. YouTube puts the length in the lower right corner |
| [`github-preview`](templates/social.html#github-preview) | The card a link to the repository shows | 1280 × 640 px | 80 80 80 80 | The descriptor and the logo |
| [`video-title`](templates/video.html#video-title) | First picture of a video or a television spot | 1920 × 1080 px | 54 96 54 96 | Inside the 5 % line that television keeps free |
| [`lower-third`](templates/video.html#lower-third) | Name and role over a picture | 1920 × 1080 px | 54 96 54 96 | Transparent: lay it over the film. Stays 5 seconds |
| [`video-end`](templates/video.html#video-end) | Last picture of a video or a television spot | 1920 × 1080 px | 54 96 54 96 | The right half stays free for the YouTube links |
| [`business-card`](templates/print.html#business-card) | Business card, two sides | 85 × 55 mm + 3 mm bleed | 5 5 5 5 | Parked. Name, role, one address. Nothing else |
| [`letterhead`](templates/print.html#letterhead) | Letter, A4 | 210 × 297 mm | 20 20 15 25 | Parked. The logo above, the company line below |
| [`envelope`](templates/print.html#envelope) | Envelope DL | 220 × 110 mm | 10 10 10 15 | Parked. The logo and the sender. The right half belongs to the post |
| [`leaflet`](templates/print.html#leaflet) | Leaflet A5, two sides | 148 × 210 mm + 3 mm bleed | 12 12 12 12 | Parked. Front: one promise. Back: what it does, why to trust it, what it costs you |
| [`poster`](templates/print.html#poster) | Poster A2; also printed as A3 or A1 | 420 × 594 mm + 3 mm bleed | 30 30 30 30 | Parked. The brand line, readable from five metres |
| [`roll-up`](templates/print.html#roll-up) | Roll-up banner | 850 × 2000 mm + 5 mm bleed | 120 70 260 70 | Parked. Logo at eye level. The lowest 26 cm hold nothing: people and tables stand before it |
| [`event-badge`](templates/print.html#event-badge) | Badge for an event, A6 | 105 × 148 mm + 3 mm bleed | 10 10 10 10 | Parked. The first name is the largest word |
<!-- END GENERATED:pieces -->

The sizes for LinkedIn, YouTube and GitHub were read in their own help pages, and the television margins at the EBU, on 2026-12-28.
Instagram publishes no table: its sizes come from a guide by Buffer, and the free edges of a story are our own cautious choice.

### Make the files

```sh
python3 tools/brand/export.py --fonts DIR
```

Every screen piece becomes a PNG in its exact size in `out/brand-kit/`; a paper piece becomes a PDF with its bleed. `DIR` holds Space
Grotesk, Inter and JetBrains Mono, which are not in this repository: take the upright files and their licences from Google Fonts.
Without them the files are drafts, and the tool says so.

The tool measures each piece with the real letters. It fails when words or the logo stand on the dots, when words run into the free edge, and
when a print file holds a font that is not ours. Move the dots or shorten the words. Then a person looks at the picture.

## Colour on paper and television

<!-- BEGIN GENERATED:broadcast -->
| Colour | Screen | Television, 8 bit (Y Cb Cr) | Television, 10 bit (Y Cb Cr) | Paper target (Lab, D50) |
|---|---|---|---|---|
| **Jet Black** | `#1B2B36` | 51 134 121 | 203 538 482 | 16.5 -4.2 -9.4 |
| **Emerald Depths** | `#04624E` | 82 129 88 | 327 515 350 | 36.5 -29.7 4.1 |
| **Emerald** | `#7EBC89` | 163 112 103 | 652 447 411 | 71.0 -28.7 19.3 |
| **Sunlit Clay** | `#EEB868` | 179 87 155 | 716 350 620 | 78.6 13.7 48.0 |
| **Raspberry** | `#D33F49` | 98 117 193 | 391 470 770 | 50.1 58.8 29.7 |
<!-- END GENERATED:broadcast -->

- **Paper:** the ink values are in [`DESIGN.md`](../DESIGN.md), section "Print and high contrast". They are a start. The Lab value is the target the
  printer measures against, and a printed proof decides.
- **The PDF files are in screen colours.** Ask the printer to convert them with the profile of their press, or to set the ink values.
- **No Pantone number is defined.** Choose one with a printed fan in the hand, never from a screen.
- **Television:** the values are for BT.709 in the narrow range. White is 235, not 255.
- **One ink:** if a thing is printed in one colour, it is Jet Black, or white on a dark ground. A stamp or an engraving uses the logo as it is.

## Texts for our pages

Ready to paste. The name is always written HookProbe. The limits for LinkedIn, YouTube and Instagram come from published guides, not from the
platforms; those for F6S are our own choice.

<!-- BEGIN GENERATED:profiles -->
### LinkedIn

https://www.linkedin.com/company/hookprobe

**Name** (9 of 100 characters)

> HookProbe

**Tagline** (100 of 120 characters)

> HookProbe OS turns one device into a local SOC, with the evidence behind its alerts. In pre-release.

**About** (914 of 2000 characters)

> Most organizations cannot staff a SOC, and the tools assume they can: separate products, a cloud tenant, a query language. HookProbe OS takes the opposite route. It is one operating system. Put it on a supported device and that device observes your network, detects intrusions and keeps the evidence, and you run it from one console that the device serves itself, with no account and no cloud. When it raises an alert, it shows the connections and devices behind it. Every permanent rule you make is shown as a plan first, and applied only when you approve it. The source is there to read, every boot image is signature-checked, and it observes by default: blocking is a decision that policy makes. It is in pre-release, and what works today is published.
>
> It is free for home users protecting their own household and for non-commercial university research. Everyone else needs a commercial licence.
>
> hookprobe.com

**Specialties** (119 of 256 characters)

> network security, intrusion detection, security operations, edge security, operating systems, post-quantum cryptography

### YouTube

https://www.youtube.com/channel/UCViOErWil6iougf4hXZLVCQ

**Name** (9 of 100 characters)

> HookProbe

**Description** (604 of 1000 characters)

> HookProbe OS is a security operating system. Install it on a supported device and that device becomes a security operations centre: it observes the network, detects intrusions, keeps the evidence and helps you respond, from one console served by the device itself. It runs with no account and no cloud, even air-gapped. Every permanent rule you make is shown as a plan first, and applied only when you approve it.
>
> HookProbe OS is in pre-release. It is free for home users protecting their own household and for non-commercial university research. Everyone else needs a commercial licence.
>
> hookprobe.com

### Instagram

https://www.instagram.com/hookprobe/

**Name** (9 of 64 characters)

> HookProbe

**Bio** (113 of 150 characters)

> A security operating system. One device becomes a local SOC, with the evidence behind its alerts. In pre-release.

### F6S

https://www.f6s.com/company/hookprobe

**Tagline** (40 of 100 characters)

> The AI-native security operating system.

**About** (604 of 1000 characters)

> HookProbe OS is a security operating system. Install it on a supported device and that device becomes a security operations centre: it observes the network, detects intrusions, keeps the evidence and helps you respond, from one console served by the device itself. It runs with no account and no cloud, even air-gapped. Every permanent rule you make is shown as a plan first, and applied only when you approve it.
>
> HookProbe OS is in pre-release. It is free for home users protecting their own household and for non-commercial university research. Everyone else needs a commercial licence.
>
> hookprobe.com

### GitHub

https://github.com/hookprobe/hookprobe

**Description** (155 of 350 characters)

> HookProbe OS is a security operating system that turns one device into a local SOC, with the evidence behind its alerts.
>
> Source-available, in pre-release.
<!-- END GENERATED:profiles -->

### A post

- One true thing, one link, one picture. Two to five short sentences, and two hashtags at most.
- The first sentence stands alone: it is all that shows before "more".
- An alert from our own network is not a post. A finding is: what happened, how we know, what to do.
- Nothing is posted by a timer unless a person read it.

Three to start with:

> HookProbe OS needs no account and no cloud. One device observes your network and shows the evidence behind its alerts, even with no connection to the internet. It is in pre-release, and what works today is published: github.com/hookprobe/hookprobe

> Read every line. Verify every boot. The source of HookProbe OS is there to read, and every boot image is checked for our signature. It is free for home users and for university research; everyone else needs a commercial licence. hookprobe.com

> What does your network talk to right now? HookProbe OS lists your devices, the names they look up and their current IPv4 connections to the internet. In pre-release: hookprobe.com

## Video and television

How a film is made, from the idea to the check, and what each platform takes: [Motion](10-motion.md).

- Title 3 to 5 seconds, then the thing itself. The last picture stays 8 seconds and leaves its right half free for links.
- Show the real product. Write "simulated data" on the picture when it is.
- Subtitles always. No music, no voice and no sound sign belong to the brand yet. A sound that we calculate ourselves is proposed in [Motion](10-motion.md).
- Nothing important moves faster than a person can read it aloud, and nothing flashes more than three times a second.

## Every place

<!-- BEGIN GENERATED:places -->
|  | Place | State | How |
|---|---|---|---|
| Online | Website | Follow the rule | The rules for a web page are in [Applications](04-applications.md); the pages are in the website's own repository |
| Online | Card a shared link shows | Ready | From a brief in `brand/briefs/` |
| Online | Browser tab, bookmark, app icon | Ready | `brand/logo/hookprobe-app-tile.svg` |
| Online | Repository on GitHub | Ready | `github-preview`. The description is above |
| Online | E-mail signature | Ready | `brand/dist/email-signature.html`. Put in your own name |
| Online | Newsletter and service mail | Follow the rule | 600 px wide, light, one button, and a plain text version |
| Social | LinkedIn | Ready | `profile-picture`, `linkedin-cover`, `post`, `post-number`.  |
| Social | YouTube | Ready | `profile-picture`, `youtube-banner`, `video-thumbnail`, `video-title`, `video-end`.  |
| Social | Instagram | Ready | `profile-picture`, `post`, `post-number`, `story`.  |
| Social | F6S | Ready | `profile-picture`. The texts are above |
| Social | Other pages under our name | Operator decides | An open question: which of them are ours, and which to close |
| Video and television | Title, name line, last picture | Ready | `video-title`, `lower-third`, `video-end`.  |
| Video and television | Television spot | Ready | `video-title`, `lower-third`, `video-end`. The same three pictures: they respect the television margins. The colour values are above |
| Video and television | Sound, jingle, voice | Operator decides | No sound belongs to the brand yet. Use none |
| Video and television | Subtitles | Follow the rule | Always there, in the interface font, two lines at most |
| Paper | Business card, letter, envelope | Parked | `business-card`, `letterhead`, `envelope`.  |
| Paper | Leaflet | Parked | `leaflet`.  |
| Paper | Data sheet, one-pager | Ready | `brand/templates/one-pager.html` |
| Paper | Poster | Parked | `poster`.  |
| Paper | Advertisement in a magazine | Parked | The poster in the size of the page, with the word pre-release and the address |
| Paper | Offer, contract, invoice | Parked | On the letterhead, in black ink. Amounts in the data font, aligned right |
| Events | Roll-up banner, stand | Parked | `roll-up`, `poster`.  |
| Events | Badge | Parked | `event-badge`.  |
| Events | Slides | Ready | `brand/templates/slides.html` |
| Events | Pin and its card | Ready | `brand/templates/pin-card.html`. Gold on Jet Black, the one exception for the logo |
| Events | Clothing, bags, cups | Follow the rule | The white logo on Jet Black, or the ink logo on white or grey, one print in one colour, 80 mm wide at least |
| Product | Mission Control, sign-in page | Ready | `brand/dist/tokens.css`; the rules are in [Applications](04-applications.md) |
| Product | Label on the device, owner's card | Follow the rule | Black on white, from the provisioning tool. It has to be read by a machine first |
| Product | Mark on the housing | Follow the rule | The emblem, 6 mm at least, in one colour or engraved |
| Product | Box and packing | Operator decides | Waits for a device that is sold |
| Product | Command line | Follow the rule | Lower case, no emoji. An example is in [Applications](04-applications.md) |
| Places | Sign on a door or a wall | Follow the rule | The logo alone, with its clear space, on a plain ground |
| Places | Vehicle | Operator decides | Nobody has asked for one |
| Press and partners | Press text | Ready | The approved texts are in `brand/rules.json`: one line, one paragraph, one page and the short company text |
| Press and partners | Our logo in the hands of others | Follow the rule | Only the files in `brand/assets.json`, never larger than theirs, and never as proof that we support them |
| Press and partners | Logos of others beside ours | Follow the rule | Only with their written yes. Never call someone a customer, a partner or an investor without it |
<!-- END GENERATED:places -->
