<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# HookProbe Storage: key management (specification baseline v0.1.0)

Status: specification for review. Section 2 has a draft implementation (section 2a, 2026-12-13), and sections
3 to 5 and 9 have one as a library (section 5a, 2026-12-24); nothing else here is implemented. The suite is the initial candidate of ADR 0081 and has had no independent cryptographic
review, and neither has the draft.

## 1. Hierarchy

```
owner recovery key        held by the owner, offline
   └─ namespace key, epoch N     held by enrolled devices; the node stores only wrapped envelopes
        └─ object key (DEK)      random 256 bits, one per immutable object generation; stored wrapped by the namespace key
             └─ chunk keys       derived, one per chunk
```

## 2. Encrypting an object (on the client)

1. Generate a random 256-bit object key.
2. Split the file into chunks.
3. Derive a key per chunk with HKDF-SHA-256, with domain separation, from the object key and: the object UUID,
   the object generation, the chunk index, the format and suite identifiers.
4. Encrypt each chunk with ChaCha20-Poly1305 under its own key. Because each key is used for exactly one
   encryption, the nonce is fixed; a key and nonce pair is never used for two contents.
5. Build the Merkle tree over the plaintext chunks; put its root in the manifest.
6. Encrypt the manifest under a key derived from the object key in the same way (its own domain label).
7. Wrap the object key under the namespace key of the current epoch.
8. Upload ciphertext, the encrypted manifest and the wrapped key.

## 2a. The draft of section 2 (2026-12-13)

`os/conductor/hsp-client`, module `seal` (cargo feature `seal`). The cipher and the key derivation are the
RustCrypto crates (`chacha20poly1305`, `hkdf`, `sha2`); no primitive is written here.

**Built:** steps 1 to 8 (step 5, the Merkle root, since #2385). A file sealed on the client goes through the node's command core and comes
back equal; the node's disk holds no byte of the file or of its manifest in the clear (a test searches it).

**Choices the draft makes that section 2 does not state. Each needs the review's eye:**

| Point | The draft's choice | Why |
|---|---|---|
| Where a chunk's tag goes | A sealed chunk is whole blocks: 4 bytes of length (**little-endian**, the one number of this format that is; found 2026-12-17, `hsp-vectors.md` section 3), the data, zero padding, all encrypted, then the 16-byte tag | The node stores whole blocks. The node sees a chunk's size in blocks, not bytes |
| Derivation input | A fixed 40-byte `info`: label, suite, format, use, namespace, object, generation, chunk index | Fixed length, so no two uses give the same bytes. The object is the node's 32-bit number, not a UUID as step 3 says: HSP has no UUID today |
| Wrapping the object key | ChaCha20-Poly1305 under a key derived from the namespace key, a fresh random 32-byte salt and the place; the clear head (suite, format, epoch) is authenticated with it | A generation uploaded twice (after a failure) with two object keys would otherwise use one key and nonce twice. Not AES-KW, not HPKE: the suite has neither for this step |
| Truncation | The sealed manifest begins with the number of chunks | A chunk's key binds its index; nothing else would show that the last chunks are missing |
| The Merkle root (step 5) | RFC 9162's tree over the plaintext chunks (leaf SHA-256(0x00, chunk), node SHA-256(0x01, left, right)), sealed inside the manifest after the chunk count | Inside, because a hash of the plaintext in the clear would let the node test guesses of a file's content. The client checks it after opening every chunk |
| Overhead | 20 bytes a chunk; 136 bytes of the 1,024-byte manifest, leaving 888 for the client | |

**Reading:** `Opening` opens the manifest, then each chunk in order, and `finish` checks the chunk count and the
root. Tested: chunks left out at either end, swapped, given twice or skipped; a manifest naming fewer chunks,
more chunks or another root.

**A part of an object** (2026-12-25): `Opening::part` opens any one chunk apart from the order. That is
sound without a proof against the root, because a chunk's key binds the namespace, the object, its generation
and the chunk's index: the bytes are the owner's and from that place. What a part does not show is that the
rest of the object is there; only every chunk in order and `finish` show that.

**Not built:** proofs for a single chunk against the root (not needed to read a part, see above; they would
let a reader show a third party that a chunk belongs to an object), drawing randomness in the library (the
caller gives the object key and the salt), keeping keys in a platform key store. Sections 3 to 5 (HPKE
distribution, the roster, revocation, recovery) are built since 2026-12-24, section 5a.

**Tests:** every length around the block edges; one bit changed at every byte of a chunk and of a stored
manifest; a chunk under another key, index, object, generation or namespace; 9,900 derived keys without a repeat;
a fixed vector, also computed by a separate script written from RFC 5869 and RFC 8439; a whole object (three chunks and the stored manifest) against `hsp-vectors.md`, whose script is kept beside it; the tree against
Certificate Transparency's published roots for 1 to 8 leaves and against the RFC's recursive definition for every
count up to 300. Keys are wiped when
dropped (`zeroize`); tested since 2026-12-28 by looking at the memory after the drop, for a namespace or object key and for a member's two secret keys (`secret_keys_are_wiped_when_dropped`). It does not cover copies a caller makes with `expose`, the stack of a function that derived a key, or a platform key store. Section 8's list, item by item, is at the end of this document.

## 3. Distributing a namespace key

A namespace key is given to a device by HPKE (RFC 9180; X25519, HKDF-SHA-256, ChaCha20-Poly1305) to that
device's public key, by a device that already holds it or from the owner's recovery material. The envelope is
stored on the node. The construction is RFC 9180's, implemented against its test vectors, not an approximation.

## 3a. The device roster

The list of enrolled device public keys is a chain of entries, each signed by an already enrolled device (the
first signs its own at set-up, bound to the node identity it paired with). Revocations are signed entries too.
Clients verify the whole chain; **a device wraps a key only to a public key on a roster it has verified.** The node
stores and serves the roster and cannot change it. This is what stops a malicious node or administrator from
having a key wrapped to a public key of its own (threat model E1).

## 4. Revocation

When a device is lost the owner:
1. revokes it (the node rejects its sessions from that moment: the device is removed at the node first, by
   the owner's command or in Mission Control, `revoked-device-access.md`);
2. creates a new namespace key, epoch N+1;
3. re-wraps the object keys under the new namespace key (file contents are not rewritten);
4. gives the new key only to the devices that remain.

What revocation cannot do: remove plaintext or keys the device already copied, or protect objects created before
the revocation against someone who holds both that device's old epoch key and the objects' ciphertext (for
example from a stolen disk). Protecting those needs an explicit re-key of their contents, which is offered as a
separate, costly operation. The product says so.

## 5. Recovery

- If the recovery key is lost while a device remains, that device creates a new one and re-wraps the root; the old one is invalidated.

- At first set-up the owner receives an offline recovery key and a verified recovery export.
- Set-up is complete only after a recovery has been rehearsed with it.
- Recovery does not depend on any server of the vendor.
- A lost recovery key cannot be replaced by an administrator or by the vendor. **All devices and the recovery key
  lost means the data is lost.**

## 5a. The draft of sections 3 to 5 and 9 (2026-12-24)

`os/conductor/hsp-client`, module `keys` (cargo feature `keys`). X25519 is `x25519-dalek` and Ed25519 is
`ed25519-compact`, the versions the handshake links; no primitive is written here. HPKE is RFC 9180's base
mode with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and ChaCha20-Poly1305, composed from those crates and checked
against the RFC's vectors (appendix A.2.1). It sends one message a context. The operator approved these five
choices on 2026-12-24; two of them depart from the text above and are marked.

| Point | The draft's choice | Why |
|---|---|---|
| Which key signs | The device's Ed25519 key signs roster entries, envelopes and checkpoints; a separate X25519 key receives namespace keys. Both come from 32 secret bytes the device keeps | One identity to compare when a device is added |
| The recovery key | 256 random bits, written down as 55 letters and digits in 11 groups with a 16-bit check. It gives a signing key and an X25519 key, and the roster names it like a member | A passphrase would need a password hash, which suite 1 has not. Named on the roster, it is sent every epoch's key and can sign a device in when none is left |
| **Revocation (departs from section 4, step 3)** | The new epoch's key seals the old epoch's key (a link). No object key is wrapped again | Wrapping every object key again needs a node command that replaces a manifest, which HSP has not. Section 4 already says what revocation cannot take back; this adds nothing to that list. Wrapping again stays a later, separate operation |
| **Where the records live (departs from section 9, "append-only")** | The roster and the envelopes are two ordinary objects of the namespace, in a reserved range of numbers. The node does not treat them specially | No new node command and no change to the format. The node cannot write a valid entry or envelope. It can serve an older version: a device that saw the roster keeps its length and head and refuses a chain that does not pass through them |
| An envelope is signed | HPKE's base mode says nothing of the sender, and the node knows every public key. An envelope carries its maker's signature, and is opened only if the maker is a member now | Without it the node could hand a device a namespace key of its own choosing |

**Built and tested** (`hsp-client/tests/keys.rs`): the roster as a chain (an entry by a stranger, out of
order, for another node or namespace, or with any one bit changed is refused; the last device cannot be
revoked; a revoked device signs nothing more); a chain cut short before a revocation, seen by a device that
kept the longer head; an envelope that opens for its member alone, with every bit changed, from a stranger and
from a device since revoked; a revocation followed by a new epoch the revoked device cannot read and the
others read back through the link; a new device signed in by the recovery key alone, from the written text;
a checkpoint by a member, by a stranger and by a revoked device.

**A finding for section 4 of the protocol (pairing, step 5):** a short code compared by eye is safe only if
both sides commit to their keys before the code is shown. Nothing here does, so a six-digit code could be
matched by trying keys. `keys::fingerprint` is 80 bits for that reason. A shorter code needs a commitment
exchange, which is a protocol change.

**In the reference shell (`hsp-sync`, 2026-12-24):** a device is revoked and a new epoch begun (`revoke`);
the others take the new key at their next run and the revoked device's next run stops. A new device is
signed in by the recovery key the owner types (`recover`) and reads every epoch. A run that stored signs
the newest root generation it saw, one checkpoint a member in a third reserved object; `check` reports a
member's checkpoint newer than the root the node answers. Tested on loopback, except that last report:
the test node cannot be put back to an older disk with its roster intact, so only the honest case is run.

**What the checkpoints do not do, found while building them:** they are stored on the node whose state they
describe. A node put back to an older disk serves the checkpoints of that older disk, which agree with it.
So a device that was away learns nothing from them about a whole rollback; `check` only reports a node that
serves a checkpoint newer than its own root, which a consistent rollback never does. What tells a device of a
rollback is still its own index, and a device that never saw the newer state cannot tell. For checkpoints to
do what section 9 asks, they must reach the other devices by a way the node does not control (a second
node, or the devices telling each other when they meet). The second is built in the reference shell since
2026-12-27, see "Checkpoints carried by hand" below. What a checkpoint does
give today is a member's signature on a state, which is what section 9 needs to tell a restore the owner
made from one the node made by itself.

A new recovery key is named with `new-recovery`, which also begins a new epoch: the old recovery key is on
the roster no longer and reads nothing stored from then on.

**What a device with a session can do to these records (tested 2026-12-24).** The roster, the envelopes,
the links and the checkpoints are ordinary objects, and the node stores what any device of the namespace
writes, a revoked device among them until its session is ended. Such a device can write over them. What
that costs and what it gives:

- It gains no key and no membership. A roster it writes is refused by every device that saw the real one
  ("cut short or replaced"), and those devices stop before storing or fetching anything.
- It can stop the others until a member runs `repair`, which puts the roster back from the copy each device
  now keeps, makes every link again from the keys the device holds, and wraps the newest key to every member
  again. The member whose copy is the longest must be the one: a shorter copy is refused by those who saw
  more, the revoked device's own copy included.
- Three weak spots were found and closed while testing this: bytes that are no envelope, written among the
  envelopes, hid every envelope added after them; links were added to what the node held, so links written
  over stayed lost; and a member could hand out an envelope for a far epoch, which left no number for the
  next revocation (now no epoch above the roster's length is taken).
- Two envelopes for one epoch with different keys (only a member can make one). A device keeps the first
  it opens. Since 2026-12-25 it notices the second: while the epoch is the newest, it stores nothing and
  names the member whose envelope differs from the key it took (reading goes on); a member revokes whoever
  handed out the wrong key, and of the two keys every device keeps the one the new epoch's key links back
  to. Not closed: a device that was handed only the wrong key and never the other has nothing to notice,
  and what it stored under that key the others cannot read; and if the member that revokes is itself the one
  holding the wrong key, that key is the one kept. A commitment to each epoch's key in the roster would
  close both; that is a change to the roster's format and is listed for the review.

**A command cut off, and two members at once (`hsp-sync/tests/cut_off.rs`, 2026-12-28, loopback).** Changing the
list takes several requests, and a link can end after any of them. Cutting `revoke` off after every datagram
showed two faults, both closed:

- The revoking device kept the new key before the node held it for anyone. Cut off there, it went on alone
  under that key: the other members could not read what it stored, and neither could the recovery key. Now a
  device keeps a new key only once the node holds it wrapped for every member.
- Cut off between the roster and the envelopes, the others saw the revocation and went on under the old key,
  which the revoked device has. The roster says how many times a member's place was taken away
  (`Roster::epochs`), so it says which epoch is due. A device whose newest key is older stores nothing and
  gives no key; reading goes on. `check` says so. This also shows a node that serves the new roster and holds
  the new key back.

The same command run again finishes it, and so does `repair` on any member. It is the same for `admit`,
`enrol`, `new-recovery` and `recover`: each was cut off after every datagram (34 to 73 places) and finished by
running it again. An `enrol` cut off before it showed the recovery key makes a new one. No format changed.

A long `push` asks for the roster's generation before every commit, one small request, and takes the new key
if a member was revoked since it began. What is left: a file whose commit was already on its way.

**Checkpoints carried by hand (`hsp-sync`, 2026-12-27).** `carry-checkpoints` writes, with no node asked,
what a device knows as text: its own checkpoint for the newest root generation its index holds, signed at
that moment, and the newest it holds of every other member. `take-checkpoints --file` on another device
checks each line as a checkpoint read from the node is checked (a member of the roster that device last
read, this node, this namespace) and keeps them in the state's `carried`. The next `check` compares the node
with them too. So a device that never saw the newer state is told that the node is behind, and a node on an
older disk cannot leave them out, because it never held them. Limits: it rests on someone carrying the text
(a file, a message; 310 characters a member); a device added after the taking device last ran is refused
until that device runs `check`; a member that signs a root generation far ahead makes the others report the
node as behind until it is revoked, which it can also do through the node; it says that the node is behind,
not which files. The text holds root generations, members' public keys and signatures: no key and nothing of
a file. Listed for the review with the rest of section 5a.

**A new device's first contact (`hsp-sync`, 2026-12-27).** A device that has seen no roster had nothing to
compare the node's with. It checked that the chain is whole, is for the node it paired with and names
itself, and a node can make all of that up: a first entry of its own, the new device added (its public keys
pass through the node when the owner admits it), and a namespace key the node knows wrapped to it. The
device would then seal its files under a key the node holds. Shown in a test: an unchecked `join` takes such
a roster and that key. Since 2026-12-27 `admit` and `members` show the roster's head (`ROSTER 2-…`, the
number of entries and the hash of the last, 66 characters, nothing secret), the person carries it to the new
device, and `join --roster` takes the node's roster only if its chain passes through that head. A roster
that grew since still passes; a made-up, older or other household's does not, and nothing is taken from it.
`join` without it stops and says so; `--unchecked-roster` is the old behaviour, for a bench. What is left:
the head is long to type (the two devices are side by side when one admits the other, so a QR or a paste is
the intended way, and the client application has to do the same); and the new device still trusts the
enrolled device's screen, as it does for the fingerprint.

**Recovery has the same first contact (`hsp-sync`, 2026-12-27).** A new device signed in by the recovery key
checked that the node's roster names that key. The key's public half is in the roster the node stores, so a
node can make up a roster of its own, add the owner's recovery key to it and wrap a namespace key it knows
to it; the recovery key opens that envelope like any other. Shown in a test: `recover` with the key alone
takes the made-up roster and the intruder's key. The owner's old files would not open under that key, which
an owner may or may not read as an attack; what the device stores afterwards is sealed under a key the node
holds. Since 2026-12-27 `enrol` shows the roster's head beside the recovery key, to be kept with it, and
`recover --roster` takes the node's roster only if it passes through a head the owner kept. Any head ever
shown does, however old: the chain only grows, also across `new-recovery`. `--unchecked-roster` is the old
behaviour.

**The recovery key vouches for the roster itself (operator, 2026-12-27; `recovery-key-binds-roster.md`,
all three decisions).** When a recovery key is made (`enrol`, `new-recovery`), the device signs with it,
once, where the roster stands: the number of entries and the hash of the last, for this node and namespace
(`hsp_client::keys::anchor`, the mark `HPSA`, 172 bytes). The record is stored at the node as an object of
its own, which the node does not read. `recover` with the key alone reads the record the typed key signed
and takes the node's roster only if it passes through that point; a roster made up around the key's public
half does not, and a record the node or an intruder writes is not signed by the key. The owner keeps one
thing, 55 characters. `enrol` no longer asks for the `ROSTER` line; `members` and `admit` still show it for
`join`.
- A node that holds no record this key signed, or a damaged one, is refused: `recover` says so and does
  not fall back. `recover --roster` is the second way, for a household enrolled before this and for a lost
  record; when the node holds a record as well, both must pass.
- A lost record cannot be made again, because no device holds the recovery key's secret. `new-recovery`
  makes a new key with a record of its own and removes the old record.
- **Not covered:** a node that serves the roster as it was when the key was made and hides what came
  after. The new device then misses later members and later revocations, and a device revoked since then
  can sign new entries after the old point. A `ROSTER` line kept from a later day covers up to that day.
- A run of `enrol` that stops between storing the roster and storing the record leaves a key without a
  record; `new-recovery` is the repair.
- Tested in loopback (`hsp-sync/tests/sync.rs`,
  `the_recovery_key_alone_refuses_a_roster_the_node_made_up_around_it`) and bit by bit
  (`hsp-client/tests/keys.rs`). Byte for byte against the independent script since 2026-12-28 (`hsp-vectors.md` section 4). Not audited.

**A revocation hidden from a device that was away (`hsp-sync`, 2026-12-27).** A device keeps the roster's
length and head and refuses a chain that does not pass through them. A device that has not run since a
revocation keeps the shorter head, and a chain cut before the revocation passes through it. Whoever can
write the records (the node, or the revoked device while its session lasts) can put the roster back as it
was and take away the new epoch's envelopes; the device that was away then goes on sealing under the old
key, which the revoked device holds. Shown in a test. A checkpoint names the roster's length when it was
signed, so since 2026-12-27 every run refuses a roster shorter than a member's checkpoint says, of the
checkpoints the state keeps. The ones read from the node do not help here (the same hand removes them); the
ones carried by hand do. So after a `revoke` the shell says: `carry-checkpoints` on this device,
`take-checkpoints` on the others. A device that was handed nothing is not protected, and that is the limit:
closing it without a person needs a way to the other devices that the node does not control. Ending the
revoked device's access at the node in the same action was approved on 2026-12-27 (`revoked-device-access.md`):
`hsp-sync revoke` asks the node first. The kernel's service does not take the request yet, so on a real node
the shell still sends the owner to Mission Control before it revokes.

**What a revocation here does not do:** it does not end the device's session at the node. That is done
where the device was paired (Mission Control), and until then the node still serves it and takes its
writes; the other devices would read a file it stores under an old epoch's key.

**Limits.** Every member may add and revoke; there is no owner apart from the members. A device on first
contact has nothing of its own to compare the roster with: it checks that the chain is whole, is for the node
it paired with, and names itself, and since 2026-12-27 that it passes through the head the person carried
from an enrolled device ("A new device's first contact" above). A device keeps the checkpoints it has read (`hsp-sync`, the state's `marks`,
2026-12-25): for every member the one that names the newest root generation, from the node or from its own
copy. So a node that once showed a device that it is behind what a member stored cannot take that back by
serving older checkpoints or none; `check` then also says how many members' checkpoints are served older than
they were read, and `repair`, or the next run that stores, puts them back. What this does not cover: a device
that never read the newer checkpoint, and a member that signs a root generation far ahead (every device that
reads it is told the node is behind until that member is revoked; only a member can). Keys are in
a file, not a platform key store. No interoperability test against a second HPKE implementation (section 8).
No cryptographic review.

## 6. Agility and post-quantum

Every envelope, manifest and record names its suite and version. A new suite (for example one whose key
distribution uses a standardised ML-KEM construction) is added with a migration that re-wraps keys; file contents
are rewritten only if the bulk cipher changes. No custom hybrid is designed here.

## 7. On the device (the node)

The node holds: its own identity key (under heqk's key custody, outside the protocol server), device public keys,
capabilities, wrapped envelopes and ciphertext. It holds no namespace key, no object key and no recovery material.

## 8. Tests this specification requires

RFC vectors for every primitive and for HPKE; an interoperability test of HPKE against an independent
implementation; tampering with every field of a chunk, a manifest and an envelope; uniqueness of key and nonce
pairs across a large generated corpus; replay of an enrolment; revocation followed by an attempt with the old
epoch; a full recovery from the recovery key alone; zeroisation of keys in memory.

As it stands 2026-12-28 (all in `os/conductor/hsp-client/tests`, on a build machine; none of it is a review):

| Required | State | Where |
|---|---|---|
| RFC vectors for every primitive | **Partial**: HKDF (RFC 5869), ChaCha20-Poly1305 (RFC 8439), Ed25519 (RFC 8032), X25519 (RFC 7748) pass in the separate script, and the code agrees with the script byte for byte on whole records; the code's primitives are their crates' and are not run against the RFC vectors one by one | `hsp-vectors.py`, `seal.rs`, `keys.rs` |
| RFC vectors for HPKE | Done: RFC 9180 appendix A.2.1 | `hpke_is_rfc_9180s` |
| HPKE against an independent implementation | **Partial**: the separate script's HPKE, written from the RFC, gives the same envelope. Same author; no one else's implementation was run | `an_envelope_is_stored_as_the_vectors_say` |
| Tampering with every field of a chunk, a manifest and an envelope | Done, one bit at every byte of a chunk and a manifest, every bit of an envelope; also every bit of a roster entry, a link, a checkpoint and the recovery record | `seal.rs`, `keys.rs` |
| Uniqueness of key and nonce pairs across a large generated corpus | **Partial**: 9,900 derived keys without a repeat. Each key is used with one fixed nonce, so a repeated key is the only way to repeat a pair; not a corpus of real files | `derived_keys_do_not_repeat_across_places_and_uses` |
| Replay of an enrolment | Done at the roster: refused while the device is a member, after it was revoked, in the chain begun anew, in another node's and another namespace's roster | `an_enrolment_replayed_is_refused` |
| Revocation followed by an attempt with the old epoch | Done | `a_revocation_makes_a_new_epoch_the_revoked_device_cannot_read`; loopback in `hsp-sync/tests/sync.rs` |
| A full recovery from the recovery key alone | Done in loopback, with the limit section 5a states (nothing about entries after the record) | `the_recovery_key_alone_brings_a_new_device_in`; `hsp-sync/tests/sync.rs` |
| Zeroisation of keys in memory | **Partial**: the key types' own memory, see section 2a | `secret_keys_are_wiped_when_dropped` |
