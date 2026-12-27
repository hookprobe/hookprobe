<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Ending a revoked device's access at the node (proposal, 2026-12-27)

Status: **proposed, nothing approved, nothing built.** It asks the operator for four decisions. Three of them
need work in the kernel's storage service, which is HomePods' to estimate and build; this text is the
Conductor's view of the client side and of the protocol.

## The decisions asked for

1. **Should revoking a device also end its access at the node, in the same owner action?**
2. **How:** a new owner command in the storage protocol that removes a device at the node (option B below)?
3. **Who may use it:** any device with the owner's right, never on itself, with Mission Control's "remove a
   device" kept as it is?
4. **Until it is built:** should the reference shell tell the owner to remove the device in Mission Control
   *before* it revokes on the roster, and refuse to go on without a yes?

**Recommendation: yes to all four.** Decision 1 is the one that matters for security. Decision 4 is client
text only and can be built at once.

## What exists today

A device is known in two places, by two different keys, and nothing links them.

| | At the node | On the roster |
|---|---|---|
| The key | The device key its HTP v2 session proves (from pairing) | Its storage keys (signing and key agreement) |
| Who keeps the list | The node (owner journal) | The devices; the node stores it as an ordinary object and does not read it |
| How a device is removed | Mission Control, "remove a device": `CLOSE` reason 1 in its sessions, key forgotten | `hsp-sync revoke`: a signed entry, then a new namespace key for the others |
| What removal stops | Every session and every storage frame | Reading anything stored after it |

- Section 4 of `key-management.md` says "revokes it (the node rejects its sessions from that moment)". That
  is true only when the owner does both removals. The roster revocation alone leaves the session open.
- The shell says so after a `revoke`. Nothing makes the owner act on it, and nothing fixes the order.

## What a revoked device with an open session can do

All three were shown in loopback tests of the reference shell (`key-management.md` section 5a).

- **Stop the household's sync** by writing over the key records, until a member runs `repair` (2026-12-24).
- **Store files under an old key** that the others accept as their own (2026-12-24).
- **Keep reading one of the others** (2026-12-27): it puts the roster back as it was and removes the new
  key's envelopes. A device that had not run since the revocation goes on under the old key.

The third turns the open session from a nuisance into a loss of confidentiality. A checkpoint carried by
hand closes it for the devices that were handed one (`hsp-sync`, 2026-12-27) and for no others.

## Decision 1: one action

A lost phone is the case revocation exists for. The owner is in a hurry and does one thing. If that one
thing leaves the phone connected, the product's sentence in section 4 is not kept. So: one owner action, both
removals, in a fixed order.

**The order:** the node first, the roster second. Once the session is closed the device cannot race the
roster write. If the second step fails, the device is out of the node and still on the roster; the command is
run again and takes up where it stopped.

## Decision 2: how

| | A. Two steps, by hand | B. Owner command (recommended) | C. The node reads the roster |
|---|---|---|---|
| What changes | Nothing; the owner removes the device in Mission Control too | One new command in the storage protocol, "remove device"; one record that links a roster member to its node device | The node checks the roster's chain and refuses a revoked member's session |
| Kernel work | None | The command in the service, which calls the removal Mission Control already uses | A roster parser and signature checks in the service; a link from session to member |
| Client work | Text | The link record; `revoke` sends the command first | The link record |
| Works without Mission Control open | No | Yes | Yes |
| Weak spot | The owner forgets, or does them in the wrong order | The link is the device's own claim (below) | The node parses a record that clients wrote: more code at the place that must stay small |

**Why B.** It reuses the node's own removal, which is built and tested (`CLOSE` reason 1, key forgotten, the
journal entry). The node still does not read client records. C does more than is needed: a node that is
honest only needs to be told, and a node that is not honest is not bound by its own check.

**The link record.** The node knows a device by a number derived from its session key. A device knows its own
number. When it joins, it signs that number with its storage signing key and stores the signature beside
the roster links. `revoke` looks the number up, checks the signature against the roster, and sends it with
the command. No change to the volume format or to the roster's entries; one more client record in the
reserved range, and one node command.

- A device can sign a number that is not its own. When it is revoked, another device is then removed at the
  node. That device pairs again; nothing is read or lost. The node could refuse to store a link whose number
  is not the writer's, which closes it, at the cost of the node reading the first bytes of that one record.
  To be agreed with HomePods.
- A device that joined before the record existed has none. `revoke` then says so and names Mission Control.

## Decision 3: who

- **Any device with the owner's right**, the right that already restores a snapshot and changes the
  snapshot schedule. No new right.
- **Never on itself**, as the roster already refuses a device revoking itself.
- **Mission Control's removal stays**, and stays the way back in: a device removed by mistake is paired
  again with the code, which only the owner at the node can show.
- What this gives a thief who holds an unlocked owner device: they can remove the other devices at the node.
  They can already restore a snapshot over every namespace. The owner pairs again from Mission Control.

## Decision 4: until it is built

Client text and one question, no protocol change:

- `hsp-sync revoke` first says: remove this device in Mission Control now, then answer yes.
- It goes on only after the yes (or `--removed-at-node` for a script).
- After the revocation it says, as today, to carry a checkpoint to the other devices.

This fixes the order and makes the second removal hard to forget. It does not make it certain.

## What none of this closes

- **A node that is itself hostile** can serve the old roster to a device that was away, whatever commands
  exist. Only a checkpoint that reaches the device by another way closes that (`carry-checkpoints`).
- **What the device already read** stays read, and its old key opens what was stored before (section 4).
- **A device removed at the node keeps its files and keys.** Removal ends access, not possession.

## Work and owners, if approved

| Piece | Owner | Size |
|---|---|---|
| Decision 4 text and question in `hsp-sync` | Conductor | Small, client only |
| The link record, written at join, read by `revoke` | Conductor | Medium, client only |
| The command in the protocol spec and in `hsp-core` | Conductor | Small; a new command number, owner's right |
| The command in the kernel's storage service, calling the node's removal | HomePods | Theirs to estimate |
| Whether the node checks a link's number against its writer | HomePods and operator | A decision |
| Tests: a revoked device's next frame is refused; the three attacks above fail | Both | Loopback first, then QEMU |

Nothing here is audited. The command and the link record go on the list for the cryptographic review.
