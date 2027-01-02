<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# image-fetch

How the bytes of an update image reach a sensor unit. See the workspace
[README](../README.md). Part of backlog item B-3 of
[`SPECTRUM_AWARE_BACKLOG.md`](../../../docs/roadmap/SPECTRUM_AWARE_BACKLOG.md).

The command "offer an update image" ([`sensor-command`](../sensor-command/)) names an image
and carries none of it. Here the unit asks for one block at a time, in order, and the node
answers. **The layout is a proposal**; it is in the crate's documentation (`src/lib.rs`).

| Rule | Why |
|---|---|
| The unit asks; a node that is asked nothing sends nothing | The unit sets the pace, and an update does not crowd out observations |
| One request at a time, and a shortest time between two | The same |
| A block that does not come is asked for again, a set number of times | A lost datagram costs one wait, and a node that is gone ends the fetch |
| Only the block that was asked for is taken: that image, that byte, that many bytes | The writer is handed each byte once, in order, and never past the offered length |
| A new channel goes on where the old one ended | A break of the link does not cost what was fetched. A restart of the unit does |

**Choosing the times:** all tries of one block together should last longer than the silence
after which the unit gives its channel up (`unit-link`). Otherwise a broken link ends the
fetch before the unit has noticed the break.

## Limits

- **It trusts no byte and checks none.** The caller hashes what it is handed and compares it
  with the offer; whether the image is genuine is for the first stage, at the next start.
- **It belongs inside the channel.** Without it anybody on the wire could make a fetch fail.
- **One block in flight is slow over a long path**: 1,024 bytes a round trip. On a wired
  link with a round trip of 1 ms that is about 1 MB a second, by arithmetic and with no gap.
- **A unit that restarts starts the fetch over.**
- The node is not told why a fetch failed: the update status has no state for it. It sees
  "offered" and then nothing, and may offer again.
- Only a bench calls this
  ([`unit-firmware`](../../../tools/build/htp-probe/unit-firmware/README.md)). It has no fuzz
  target. Nothing was measured on hardware.

Ten tests, one of them 2,000 images over a line that loses, repeats, delays and breaks.
