<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# HookProbe Storage: Finder, Files and Explorer through native client integrations (design baseline v0.1.0)

Status: design for review. No client exists; the first slice of the shared core does (section 2a, 2026-12-13). Decided by ADR 0078 D3 (operator, 2026-12-08): these are client-side
HSP integrations, **not additional storage protocols**. The node speaks only HSP.

## 1. The idea

Each desktop and phone system has an extension point that lets an application present remote storage inside the
system's own file manager, with files that appear on demand. The HookProbe client on each platform implements
that extension. To the user it looks like a mounted location; underneath, every listing, read and write is an HSP
operation, and encryption and decryption happen inside the client.

| Platform | Extension point | In the system file manager |
|---|---|---|
| macOS | File Provider (a replicated extension) | A location in Finder's sidebar |
| iOS, iPadOS | File Provider | A location in the Files app |
| Windows 10 and 11 | Cloud Files API (a sync root with placeholder files) | A folder in Explorer with on-demand files |
| Android | Documents provider (Storage Access Framework) | A source in the system picker and in file apps |

Time Machine is not covered and is excluded from v1 (ADR 0075 D4).

## 2. One core, thin shells

The client is one shared core and a small shell per platform:

- **Core (Rust, shared):** HSP, the end-to-end layer (`key-management.md`), the local index of decrypted
  manifests, the transfer engine with resumption, conflict detection. It builds on every platform and is the same
  code the node's tests talk to.
- **Shell (per platform, in the platform's language):** the extension the system loads, the user interface for
  pairing and device management, and the platform key store.

The requirement that the product be built in Rust or C from scratch with no Linux and no Python applies to the
node. A client shell uses the platform's own interfaces because the system loads nothing else as an extension.

## 2a. What exists of the core (2026-12-13)

`os/conductor/hsp-client`: the client's side of HSP as a sans-IO Rust crate (`no_std`, no allocation, no
`unsafe`).

| Part | What it does |
|---|---|
| `Client`, `Answer` | Writes requests, reads answers and refusals |
| `Upload` | `BEGIN_PUT`, every chunk in parts no larger than the caller's window, `COMMIT_OBJECT`. Checks the hash the node answers for each chunk against what it read. Sends a request again, with the same number, when the answer was lost. Gives the transfer up at the node (`ABORT_TRANSFER`) when it fails. Taken up again after a restart (`Upload::resume`): it asks the node what is missing (`RESUME_TRANSFER`), sends only that, and hashes the rest from the source for the commit |
| `Listing` | A namespace's objects page by page (`LIST_OBJECTS`): number, generation, chunk count and stored manifest of each. A page holds what the node's answer does, at most 8 |
| `Client::delete_object`, `Client::storage_status` | The two single requests; `deleted` and `status` read the answers. A delete names the generation the client last saw, so it never removes a version it has not seen |
| `Client::create_snapshot`, `delete_snapshot`, `restore_snapshot`, `Snapshots` | Snapshots of the whole volume: take one (numbers 0 to 31, an optional lock, a label), list them page by page (the node's scheduled ones too), delete an unlocked one, restore one (the owner only). `snapshot_made`, `snapshot_gone` and `snapshot_restored` read the answers |
| `Verify` | Has the node read an object again and check each chunk against its hash (`VERIFY_OBJECT`), about 16 MiB a command. Names every damaged chunk and goes on after it. Nothing of the object is sent |
| `Newest` | The highest root generation seen from the node. An answer from a lower one is refused as a rollback (`hsp-v1-spec.md` section 9, the first half) |
| `index::Index` | What the device remembers of one namespace of one node between sessions: the newest root generation and each object's generation, written to bytes (`store`) and read back (`open`). The caller gives the room, 12 bytes an object in the file |
| `Download` | The record, then every chunk in parts. Checks each chunk against the hash the node states, and that the generation does not change under it. `until` stops before a chunk, so with `resume` a part of an object comes down and not the rest (2026-12-25); `seal::Opening::part` opens such a chunk apart from the order, as the chunk it was stored as and no other. A part says nothing of the chunks not asked for |

- **The session with the node** (`hsp_link::remote::Remote`, 2026-12-16; HSP is carried inside HTP v2, ADR 0078
  amendment 1). It takes the two record keys the handshake gave and is then the core's whole link to the node:
  - one command at a time: `begin` with the request the parts above wrote, `send` and `receive` until the
    answer is whole;
  - it cuts the command in parts, sends lost parts again, and follows the path's speed (`hsp-link`);
  - it sends a keepalive after 25 s of silence, and hands on what else the session carries (control messages,
    the tunnel's IP packets);
  - a shell gives it datagrams and the time, and sends what it writes. It owns no socket.
- **One object for a shell: `hsp_link::device::Device`** (2026-12-18). It keeps the device's sessions with
  its node, so a shell does not write the order of calls below itself.
  - A shell gives it the device's key and the node's keys, then only carries datagrams, tells the time and
    gives randomness: `send` until it returns nothing, `receive` for each datagram, `deadline` for the timer.
  - It opens the first session; sends the handshake again to a node that does not answer (5 times over
    31 s, then quiet for 8 s, then again); answers a busy node's cookie; opens the next session an hour
    before the old one ends.
  - **A command is never moved between sessions.** The next session is opened beside the old one and taken
    into use between two commands. A command cut off by the old session's end fails once with "handshake
    again"; the next one runs on the new session.
  - An upload cut off that way is taken up again with `Upload::resume`. **Do it within 60 seconds**: the
    node forgets a transfer after 60 s with no command (HomePods, 2026-12-17). Later, begin the upload anew.
  - **The old session is closed, not left** (2026-12-20; asked for by HomePods, 2026-12-18). When the first
    command on the new session has been answered, the device sends the node a `CLOSE` inside the old session
    (HTP v2 section 6, reason 0) and drops it, so the node's slot is free at once. It is a hint: nothing
    waits for it and the node answers nothing. An old session past its 24 hours is dropped with no message.
  - **A `CLOSE` from the node ends that session at once**, with the command under way on it. `receive` hands
    the shell the message (`Event::Control`), which says why (HomePods, 2026-12-20):
    - **1, revoked:** the device stops for good. It drops every session, sends nothing more, and `begin`
      answers `Revoked`. The shell says "pair this device again". `retry()` is for a user who asks to try
      once more; a node that still has the device revoked answers nothing.
    - **2, the node restarts:** the device handshakes again after 8 s.
  - **A node that restarted without a word** (it lost power) knows none of its sessions and answers nothing
    sent in one. Until 2026-12-28 a device went on sending in the dead session until its renewal, up to 23
    hours later, and every command timed out. Now a command that ends with a timeout makes the device open
    another session beside the old one. A program at work was back after 36 s on loopback, 30 of them the wait
    of the command that got no answer.
    - **3, handshake again:** the device does so at once.
  - **Keepalives:** every 25 s on the session in use. The node ends a session it has not heard for 90 s
    (HomePods, 2026-12-18).
  - **The shell's loop can be the simplest one** (2026-12-20): send until there is nothing, take what
    arrives, sleep until `deadline`. After a record is taken, `deadline` says "now" until `send` was called,
    so a command's next parts go out when their acknowledgement arrives. Before this, such a loop sent one
    window of a long command per keepalive: 25 s for every 16 parts.
  - **A whole backup on a bad link** (`hsp-link/tests/backup.rs`, simulated): a 1 MB file goes up and comes
    back through `Device` and `hsp-client` with 1 datagram in 8 lost each way, the node out of reach for
    25 s in the middle, and the session renewed on the way. It took 42 s in all, 25 of them out of reach.
    One command timed out and was sent again; the file was committed once and read back the same.
  - **What to expect on a real link** (simulated with delay, `hsp-link/tests/wire.rs`): 1 MB goes up in
    about 1.5 s on Wi-Fi that loses 1 datagram in 16, and in about 8 s on a mobile link with 40 to 90 ms each
    way and the same loss. On a link with 150 to 400 ms each way that loses 1 in 8 it takes about a minute
    (HSP specification, section 3a). Measured on one real link, a quiet 5 GHz Wi-Fi hop to the bench CM5
    (2026-12-22 and 23): 1 MiB up in 0.5 to 0.7 s and down in 0.3 to 0.4 s; 16 MiB at about 29 Mbit/s each
    way, and 18 to 26 Mbit/s beside a 60 Mbit/s flow on the same radio. Nothing sent again in any run.
    Since the node holds changes to its tree (#2769), 1 MiB in chunks of 64 kB goes up at 27 to 29 Mbit/s
    as well (0.3 s), so a client need not choose large chunks for speed.
  - **A newly paired device waits for the owner** (2026-12-20). Until the owner confirms it in Mission
    Control, the node answers its commands with `WAIT`. `pending()` is then true and a command under way
    ends at once. Show "confirm this device on your HookProbe" and try a status command every few seconds;
    the first answer ends the waiting. If the owner declines, the node's `CLOSE` says revoked.
  - **A command ends, always** (2026-12-20). If the node stops acknowledging the request, the command
    fails with a timeout after about 20 s. If the node took the whole request and then sends nothing for
    30 s (it lost power), the command fails with the same timeout. The session stays. Send the command again
    with the same HSP request number: the node answers a repeated request, it does not run it twice.
  - **What a lossy link costs** (simulated, 12 runs each: open, 40 commands, 23 idle hours, renewal, 10
    commands). Every command was answered and none ran twice at every rate. Time is lost mostly in the
    handshake, whose datagrams must all arrive from one sending:

    | Datagrams lost | Slowest open | Slowest command | Slowest renewal | "Node silent" reported |
    |---|---|---|---|---|
    | 1 in 16 | 1 s | 0.7 s | 1 s late | never |
    | 1 in 8 | 3 s | 0.4 s | 15 s late | never |
    | 1 in 4 | 85 s | 2.5 s | 40 s late | 3 times in 24 handshakes |

    A renewal that is late costs nothing: the old session has an hour left.
  - It is 13.4 KB of state (three sessions at most and a handshake's buffers), holds no heap and owns no
    socket.
  - Tested against a node played in the test (`hsp-link/tests/device.rs`): open, renew while a command runs,
    the close of the old session, a close from the node for each reason, a silent node, a cookie, an answer changed on the
    path, a session that ends with no next one, no randomness, a link that loses 1 in 16, 1 in 8 and 1 in 4
    datagrams, an answer that lost a datagram, a node that takes a request and says nothing, a device the owner has not
    confirmed. Not on a real
    link.
- **Opening the session** (`hsp_link::connect`, 2026-12-17). What `Device` is built on. `Hello` makes the HTP v2 handshake as the
  initiator and gives a `Channel`; `channel.storage()` is the session above on it.
  - The cryptography is `htp-noise`, the kernel's own crate: both ends run one implementation of the
    handshake and of the record layer. Nothing of it is written in the client core.
  - A shell brings four things: the device's Ed25519 identity from the platform's key store, the node's
    static keys from pairing, randomness that fails rather than degrades, and a random index.
  - A failed handshake is an error, never a weaker mode. A datagram that is not the node's answer is dropped
    and does not end a good handshake.
  - The handshake's datagrams are written and read by the crate's `htp_hs`, the code the kernel calls
    (2026-12-17, HomePods #2595): there is one copy of that framing, not two.
  - Tested against the responder half of the same crate. The test's node reads and writes the handshake
    datagrams by hand from the specification, so it is a second reading of `htp_hs`. The node's records are
    written by `htp-wire` in one test and by the kernel's `htp_rec` in another: each opens the device's and
    the device opens theirs. Not on a real link.
  - The device's records are written and read by `htp_rec::seal_tx` / `open_rx` (2026-12-18), the functions
    the node calls: one copy of that framing too.
  - **A node must open a device's records with `RecordRx`.** The device changes key after an hour, 1 GiB or
    2^20 records, and the specification makes that mandatory for both ends (section 4; agreed with HomePods
    2026-12-17). The kernel's storage service is not on a session yet.
  - **A session lives 24 hours.** `channel.renew_due(now)` turns true an hour before the end (or when the
    keys are used up): a shell then makes a new `Hello` and moves to the new session when it is open. After
    24 hours the old one sends nothing, and a command on it fails with "handshake again". A shell that
    ignores `renew_due` loses nothing stored: an upload resumes on the next session.
  - **The whole way in one test** (`hsp-link/tests/journey.rs`, 2026-12-18): a device pairs from the QR
    code, opens a session, starts a 4-chunk upload, the session reaches 24 hours in the middle, the device
    opens the next session on the kept keys, takes the upload up again and reads the same bytes back. 17
    commands against 14 with no interruption. The node in it is test code built from the node's own pieces
    (`htp-noise`, `hsp_link::Server`, `hsp-core` on `hpsf`); the link loses nothing.
  - **A busy node may answer with a cookie** instead of reading the first message, to see that the sender
    is where it says it is. `hello.retry_at()` then gives a time and `hello.resend(now, ..)` sends the
    first message again with the cookie, at most once a second. A shell needs only to call these two
    beside its own timeout. A forged cookie costs one wasted retry and nothing else.
- **Pairing** (`hsp_link::pairing`, 2026-12-17). `Pairing::scan` reads the QR code; `request` and `keys`
  fetch the node's keys; `hello` begins the first handshake with the code, the device's key and its name.
  - A shell cannot get the node's keys any other way than through the check against the QR code. Keys that
    do not match are an error and are not handed out; the right answer may still come after a wrong one.
  - A shell keeps the node's keys for every later session. The code is used once and is not kept.
  - The name is shown to the owner, so one with control characters is refused before anything is sent.
  - After the handshake the device is not enrolled until the owner confirms it on the node.
  - The node pairs devices since 2026-12-20 (the kernel's `[P-htp-stor]` gate, in QEMU).
  - **A phone's key is in its hardware** (2026-12-21). Give `Identity::P256(&signer)` in place of a key
    pair, where `signer` implements `hsp_link::suite2::P256Signer`:
    - `key()`: the public key, 33 bytes, compressed.
    - `sign(h)`: have the key store sign the 32 bytes with ECDSA P-256 and SHA-256
      (`SHA256withECDSA` on Android, `ecdsaSignatureMessageX962SHA256` on Apple platforms), and pass its
      DER through `suite2::from_der`.
    - Create the key so that it signs without the user present: a session is renewed every 23 hours,
      also while the phone is locked after first unlock.
    - The key store is asked once for each session opened, about once a day. If it refuses, the device
      reports `connect::Error::Signer` and asks again after 8 seconds.
    - Not tried on a real key store yet; tested with a P-256 key in memory.
- **Tested against the node's own command core** on the storage engine, with the kernel service's limits (16
  blocks of bulk data a command, answers of 1,400 bytes): a 4-chunk object with a 4 MiB chunk up and down, every
  third answer lost, a bit changed on the way up, a refused commit.
- **Tested against a node that lies** (`tests/hostile.rs`): 7,150 exchanges with the node's command core in
  which answers and bulk data are changed on the way back (bits flipped, extreme numbers, answers cut short or
  swapped for earlier ones, data cut, grown or replaced). The client never panics, in a debug build where an
  overflow would, and no list or check runs for ever. A sealed object read through `seal::Opening` gives the
  stored bytes or an error, never other bytes, and is whole only when every chunk came. This is a test with
  fixed seeds, not a proof, and not a substitute for the cryptographic review.
- **Object encryption, a draft** (module `seal`, `key-management.md` section 2a): chunks and the manifest sealed
  on the client. No cryptographic review has looked at it. The transfers themselves still send whatever bytes
  they are given.
- **A file sealed as it goes up** (`seal::Sealing`): the upload's source seals each chunk when the upload asks for
  it, so one chunk is in memory at a time (4 MiB at most), and builds the root on the way. The manifest is sealed
  and set when the upload is at its commit (`Upload::at_commit`, `Upload::set_manifest`). It works with a
  transfer taken up again: the chunks the node has are sealed again on the client, for their hashes and the
  root, and not sent.
  - **Call `Upload::pass_held` before you ask `at_commit`.** When the node already has every chunk, the upload reaches its commit
    without sending one. `next` refuses a commit without a manifest (`Error::NoManifest`); nothing is lost, set it and ask again.
- **An object opened as it comes down** (`seal::Opening`): the manifest, then every chunk in order, then
  `finish`. A chunk's bytes are the owner's as soon as it opens. The object is whole only when `finish` says so:
  a node that leaves out the last chunks is seen there and nowhere earlier. A shell must not show a file as
  complete, or let it replace an older copy, before that.
- **Snapshots, what a shell must know:**
  - A lock cannot be taken back by any device. Until its time the snapshot's blocks stay in use.
  - The node takes a device's lock up to 30 days ahead of its own clock. A later one is refused (`TOO_LARGE`,
    the detail is the latest time it takes); while the node does not know the time, any lock is refused
    (`NO_CLOCK`) and an unlocked snapshot is still taken. A shell offers no longer lock than that.
  - A restore puts every namespace back, not only this device's, and loses what was written since unless
    another snapshot holds it. The node takes it from the owner only. A shell asks the owner twice.
  - After a restore every generation the client kept is from before it: list again.
  - A label is stored as given. A shell that puts text in it seals the text first.
- **`Verify` is the node's word about its own disk.** It shows that the node still stores what it was given,
  not that the bytes are the owner's: only reading the object and opening it shows that. It repairs nothing. An
  object with a damaged chunk is put again from the client's own copy.
- **A delete does not give the space back at once.** The node keeps its last 8 roots, and a block is free only
  when none of them names it. On a volume that is nearly full, a put straight after a delete can still be
  refused `FULL`. On a volume with snapshots the blocks stay until the snapshots that hold them are gone (30
  days with the default schedule). A shell shows "in use" from `storage_status`, not from what it deleted.
- **Rollback, what is caught and what is not** (`Newest`):
  - Caught: a node that comes back on an older state of the whole volume. Its root generation is lower than one
    the client saw, and the client refuses the answer. Tested by putting an older copy of the disk back.
  - The shell must store the value with the node's identity and start from it again. A client that starts from
    0 notices nothing.
  - Caught for objects this device has seen (2026-12-15): a node that keeps its root generation growing and
    serves an older version of one object. The shell gives the generation its index holds to
    `Download::at_least`, and checks a list's entries with `not_older`; an older one is `Error::Stale`, at the
    object's record, before any chunk is asked for. Tested with a node put back on an old disk whose root
    generation was then made to grow.
  - A whole namespace in one pass (2026-12-15): `Audit` takes the index and every page of a listing and
    names each object that is not as the index holds it: `New`, `Newer`, `Stale`, `Gone`. No object is
    downloaded. A node put back on an old disk shows every object this device replaced since as `Stale` and
    every one it stored since as `Gone`. `Gone` is also what another device's delete looks like. A listing
    whose pages were read in different root generations is not one view (`Audit::moved`); the shell lists again.
  - `Stale` also comes when another device deleted an object and stored it again (a new object begins at
    generation 1). The shell cannot tell the two apart without the owner's signed checkpoints; it asks the
    owner and shows nothing of the answer.
  - Not caught: an older version of an object only another device has seen, and a device's first contact.
    Both need the owner's signed checkpoints, which wait for key distribution.
- **Keeping it between sessions** (`index::Index`, 2026-12-24). Everything above is only as good as what the
  client still knows when it starts again.
  - The shell opens the file's bytes with `Index::open` for the node's identity and the namespace, or begins
    with `Index::new` at a first contact. It gives every root generation to `see`, an object's generation
    after its own commit to `hold`, takes an object out with `forget` after its own delete, and takes
    `floor(object)` to `Download::at_least` and as an upload's base. `known()` is what `Audit::new` takes.
  - **After a commit, the shell gives the index the commit's root** (`Upload::root`, then `Index::see`).
    A listing or a status answer from before the upload is older than what the device has now seen.
  - **A listing in one pass** (`index::Refresh`, 2026-12-24): the shell gives it every page of a listing and
    the index. Each page's root generation is checked first (a lower one ends it, nothing taken). Objects
    another device stored or replaced are taken into the index and named; `Stale` and `Gone` are named
    and the index keeps its floor. It names exactly what `Audit` names. If the pages were read in different
    root generations (`moved`), the shell lists again before it calls the index complete.
  - `accept` takes an audit's finding in. `New` and `Newer` need no question. `Stale` and `Gone` are given
    to it only after the owner was asked: the floor that refused the answer is then gone.
  - **Write a new file and rename it over the old one**, before the change is shown as done. A file cut
    short or damaged is refused whole (`Damaged`), and so is another node's (`Other`). A device with no
    file is at its first contact again.
  - **The hash finds damage, not a file put back.** Whoever can write the device's files can put an older
    index back. Keep it where the device's key is kept, and do not restore it from a backup without asking.
  - Tested with a second session that has the file's bytes and nothing else: a node on an old disk is
    refused at its first answer, and one that made its root grow at the object and in the listing.
- **Not in it:** key distribution, revocation and recovery, the local index of names (the generations are
  in `index::Index`), and any transport. A
  listing is not one consistent view: the namespace can change between pages, and each page says the root
  generation it was read in. The download's own hash check catches damage between the node's disk and the client; that the
  bytes are the owner's is shown by opening them with `seal` (each chunk, the chunk count and the root).
- **Taking an upload up again needs two things kept across the restart:** the transfer's number and its token
  (`Upload::transfer`). Where a platform keeps them is the shell's work.
- **Taking a download up again** (`Download::resume`) needs the generation and the number of chunks already
  whole. If the object was written meanwhile the node's record says so (`Changed`), and the download starts
  anew. With object encryption the chunks already held in the clear go into `seal::Opening::held`, so the
  object is still checked as a whole at the end; a held chunk that is not the object's fails `finish`.
- **A reference shell on the build host** (`os/conductor/hsp-sync`, 2026-12-24). It is not a product and not
  a platform shell: it shows the order of calls a shell has, with real files and a real socket.
  - `hsp-sync init` draws a namespace key into a state folder; `push` stores every new or changed file of a
    folder, each sealed under its own key; `pull` fetches every object into a folder under the name its
    manifest carries, and needs the key and nothing else; `check` lists and reports.
  - `read --name FILE --from BYTE --len BYTES --out FILE` (2026-12-25) reads a part of one file: the record,
    the first chunk (which says how long a chunk of this file is) and the chunks the bytes are in. A file
    this device neither stored nor fetched is found by reading the records for its name. Every byte is the
    owner's and from that place in the file; **that the file is whole is not checked**, and nothing is
    written into the tables `pull` keeps. A file stored again between the two requests is refused. Loopback:
    1,000 bytes out of the middle of an 11-chunk file fetch 2 chunks.
    The chunk length of a version is kept after its first read (the state's `chunklen`), so the reads after
    it fetch only the chunks the bytes are in: 1 chunk for those 1,000 bytes. Every chunk fetched must have
    the length its place gives it, so a kept length that is not the file's is found out and not used.
  - `push` **holds back a folder rewritten as a whole** (2026-12-26). Every file is hashed before any is
    stored; when `--mass` files (default 100) or more that the node already holds have changed, nothing is
    stored, new files included, and the run ends with `RESULT attention`.
    - Why: a program that rewrote the folder, as ransomware does, is otherwise carried to the node by the
      next run, and only a snapshot brings the files back. Held back, the node still has them as they were
      and `pull --to` another folder fetches them.
    - `--accept-mass-change` is the owner saying the change is theirs. A second run without it is held
      back again.
    - It counts this folder against this state. It does not see what another device stores, and a folder
      of fewer files than the bound is never held back.
    - **100 is the node's own first value for one device in an hour (`hsp_core::MASS_CHANGE`) and is not
      measured.** A bound from real use is still owed for both.
    - Loopback: six documents rewritten and a note added, bound 4: nothing stored, the six fetched as they
      were by a device with the key alone.
  - `verify [--name FILE | --sample N]` (2026-12-25) reads the store back and checks it as `pull` does,
    **writing nothing**: every chunk opens as the chunk it was stored as, the chunks are as many as the
    manifest names, and the bytes are as many as it says. It is the owner's check that a backup can still
    be read.
    - It costs a download of everything it checks. `--sample N` checks N objects drawn at random, which a
      large store can afford every day; a fault in one object is found only with the chance of drawing it,
      and the output says the others were not looked at.
    - An object under a key this device does not hold, or older than this device has seen, is refused, not
      passed.
    - A file that is whole on the node and is not the bytes this device stored or fetched at that
      generation is named (`DIFFERS`). After a restore a generation's number can be used again, so this is
      a finding for the owner and not proof of a fault.
    - Loopback: three files whole and equal to what was stored; one by name; a sample of two; a device
      with the key alone; another key passes nothing; a device holding newer generations after a restore
      passes none of the restored files. **Not tested: a block damaged on a real disk**, which the node's
      own scrub and the chunk's authentication are there for.
  - `snapshot --number N [--lock-days D]`, `snapshots`, `drop-snapshot --number N` and
    `restore --number N` (2026-12-25) are the volume's snapshots from the shell. A lock is at most 30 days
    and **cannot be taken back**; the label says nothing, because the node stores it in the clear.
    - `restore` is the owner's: **every namespace goes back, and what was stored since is lost.** The device
      that commands it takes the step back into its index, and an enrolled device then puts the key
      records back as it knows them, so a device revoked since the snapshot stays revoked.
    - **Every other device refuses the restored objects**: to it the node serves old data, which is what a
      node on an old disk looks like. It takes them after `check --accept-restored`, the owner's word on
      that device. Nothing the node says can stand in for that word.
    - The folder on the computer is not touched: `pull` fetches the restored files, and a `push` of a folder
      that still holds the unwanted versions stores them again.
    - Loopback, one case: a file written over, one removed and one added after a locked snapshot; after the
      restore the first two are back byte for byte and the third is gone, on both devices.
    - **On a node today these four commands are refused**: the node's service gives no device the snapshot
      or the owner's right yet.
  - Every command begins by taking the node's listing into the index (`index::Refresh`) and writes the
    index file to a new file renamed over the old one. After each object stored it gives the index the
    root the commit answered (`Upload::root`, 2026-12-24): without it the index would know only the root
    from before the run, and a node put back to just after that listing would pass the root check.
  - A node on an older disk ends the command before anything is sent or fetched. An object listed older or
    not listed is named and left alone until the owner decides (`check --accept-gone` for the second). A
    file another device stored a newer generation of is not written over.
  - **Several devices at the same moment** (2026-12-28, `hsp-sync/tests/together.rs`, loopback, a test node
    with one buffer):
    - Two new files can want the same object number. The node keeps the first; the other device lists again,
      takes another number and sends its file again under a new key.
    - The checkpoints are one shared record. A device refused there reads it again and adds its own.
    - Two changes to one file: the first stored is kept, the other device is told and nothing is written
      over. Its folder keeps its own version.
    - A listing that moves while it is read is taken again once and then used. It can lack a file stored in
      that moment, which the next run sees. Before, a run ended with an error beside a device that stored
      without a pause.
    - Two members who change the member list at the same moment both get what they asked for: the later one
      reads the list again and adds its own (`hsp-sync/tests/cut_off.rs`, 36 pairs).
  - **Power lost at the node, or the program killed** (2026-12-28, `hsp-sync/tests/power.rs` and `killed.rs`,
    loopback, a disk in memory whose write cache is lost, single writes torn in half):
    - The node loses power in each of 283 writes and flushes, or after each of 575 datagrams, while files are
      stored, replaced and removed. The program is killed in each of 257 changes it makes to a file. After every
      one: what a command said was stored is there, the node is not taken for one on an older disk, no key is
      lost, and the same commands again finish the work.
    - **An upload the node stored, with the answer lost, is known for this device's own**: its record opens to
      the key drawn for that one upload, which `pending` keeps. Before, a new file was stored a second time
      under another number, and a replaced file counted as another device's: later changes to it were refused.
    - A removal that was done and not answered is no finding: `removing` names what was asked.
    - `put-back` ended before the old file was stored is finished by the same command.
    - An upload under way when the node restarted is begun again by the same run.
    - Every file of the state is written beside its place, synced and renamed. `init` wrote the key in place:
      ended there, an empty key file was left that no command got past.
    - **The computer the program runs on loses its power too** (2026-12-28, the same 257 places and once after the
      command is done; three ways each: every name changed since its folder was last synced is as before, or some
      of them, drawn). Before, a renamed file's folder was not synced: a key, a table or a fetched file that a
      command had reported could be the old one again, and an old file under a table that named the new one was
      stored as a change over it. Every write of the state and every fetched file now syncs its folder. About 10 ms
      more for a file on the Mac the tests run on (storing 150 files of 5 kB: 1.9 to 2.2 s before, 3.3 to 3.9 s after).
      On Windows a folder cannot be synced this way.
    - Not covered: a real drive, a real power cut.
  - **One program at a time** (2026-12-28): each command holds a lock on the state folder (`lock`) and another says
    so and does nothing. The lock goes with the program, however it ends. An app that calls the library takes it
    with `hsp_sync::files::hold`.
  - **Two devices and one file** (2026-12-28, `hsp-sync/tests/state.rs`):
    - A device that fetched another's version could never store that file again: its table still named the version
      it had stored itself. Now the table follows what `pull` writes into the folder `push` stores.
    - `pull` wrote over a file changed here and not stored yet. Now that file stays, the object is refused by
      name, and moving the file away and running `pull` again gives both.
    - A `pull` into another folder changes nothing for the stored one.
  - **An ordinary week of two devices** (2026-12-28, `hsp-sync/tests/week.rs`, `killed.rs`, loopback):
    - **Two files of one name, made on two devices, are both kept.** Before, `pull` wrote the other device's file
      over this one's own stored file and said nothing. Now one is written as `name (object N)`, and a change to it
      is a change to that object. The file this device stored keeps the plain name; in a folder nothing was stored
      from, the newer object has it. The device that holds the newer object does not show the older one: `pull`
      names it. Once either file is renamed, both devices have both.
    - **A renamed file is the same object.** Before, the old name stayed on the node and came back into the folder.
      `push` knows a rename by the bytes: gone under one name, there under a new one. The other device moves its
      file. The bytes go up again. A file renamed and changed between two runs is a new file, and the old one stays
      until it is removed by name. An empty file is never taken for a renamed one.
    - **A device can remove a file it only fetched.** Before, only the device that stored it could.
    - A removed file that is still in another device's folder is stored again once that device accepted the removal
      (`check --accept-gone`, which says so). It has to be deleted there first.
    - Names this disk takes for one (`Photo.txt` and `photo.txt`, or two spellings of an accent) are both written,
      one of them as `name (object N)`.
    - A run cut off in each of 80 places of a rename or of two files of one name, as a kill and as a loss of power,
      is finished by the next runs with each file there once.
    - Two files that change names with each other can take a second `pull`. Empty folders are not stored.
  - **What a `push` leaves out is named** (2026-12-29, `hsp-sync/tests/left_out.rs`, loopback). Before, a link, a pipe or
    an entry that could not be looked at was passed over without a word, and one folder that could not be read stopped
    the whole run. Now links and pipes are listed as `LEFT OUT`, a folder that cannot be read is `SKIPPED` and the rest
    is stored. A copy of a file inside such a folder is a new file and not taken for the renamed one.
  - **A file's date is kept:** the date it was last changed, sealed with its name, comes back with every fetch. A new
    date alone sends nothing. Files stored before 2026-12-29 have none (`file-dates.md`).
  - **A folder of many files** (2026-12-28, `hsp-sync/tests/large.rs`, loopback): each file stored or fetched wrote
    the whole index and table again, so a run wrote the square of the number of files. For 2,500 small files that
    was 342 MB in a push and 301 MB in a pull; it is 3.9 MB and 0.6 MB now. By the same rule 50,000 files would
    have been well over 100 GB. Each file now adds one record to a journal (`index.log`, `table.log`,
    `fetched.log`), synced and with its own hash, and the run's end writes the files whole. After a run that was
    cut off, the next command does. A last record cut short is left out; a damaged one with whole ones after it
    ends the command, and nothing is guessed. The shell's index holds 1,048,576 objects (65,536 before).
    - Not measured: more than 2,500 files, a real node. The test node's disk is full before 4,000.
    - Files that nothing says have changed are not read, since 2026-12-29 (`finding-changed-files.md`).
  - **A state folder from an old backup** (same test as two devices and one file): nothing newer is written over, on the node or here. Run
    `pull` into the folder first, then `push`. The other way round, files first stored after the backup are
    stored once more under another number, and `pull` names the older ones from then on.
  - A fetched file is written beside its place and takes its name only after `Opening::finish`.
  - `remove --name FILE` deletes one object by the name this state stored or fetched it under. It is refused when the
    node lists the object older or not at all, and when another device has stored a newer generation. The
    index forgets the object and keeps the root the delete answered; the state keeps the highest number
    it has used, so a removed object's number is not given to a new file. A folder's file that is gone is
    not removed by `push`: removing is always asked for by name.
  - A file is read a chunk at a time, twice: once for its hash, which says whether it is the one already
    stored, and once as it goes up. The manifest is sealed at the commit over the chunks that were sent
    (`Upload::at_commit`, `set_manifest`), so what is stored always opens. A file whose length or
    modification time changed between the two is not committed: its transfer is aborted at the node
    (`Upload::give_up`, 2026-12-24) and the next run stores it. A change that keeps both is not seen by
    this check; the next run's hash sees it.
  - `pull` keeps what it wrote (object, generation, the file's hash) and leaves an object out when the
    index holds the same generation and the file in the folder still has that hash. A file
    deleted in the folder is fetched again; one changed there is kept and named, since 2026-12-28 (before, it
    was written over). The listing is still taken and checked on every run.
  - An upload that a run did not see end (the link went down, the program was stopped) is taken up again
    by the next `push` (`Upload::resume`): the node says which chunks it lacks and only those are sent.
    The state keeps what that needs in `pending`, with that one object's key, readable by its owner
    alone. It is used only if the file has the same hash and length and the chunk size is the same;
    otherwise, and if the node no longer has the transfer, the file goes up whole under a new key. One
    upload is kept at a time. The node keeps a transfer that receives nothing for its idle time: 60 s
    today (HomePods, 2026-12-24), so only a short break is bridged; after that the file goes up whole.
    A node's service can set a longer time since 2026-12-24 (`hsp_core::Core::set_idle`).
  - A download that stops is taken up again by the next `pull` into the same folder
    (`Download::resume`): the state's `fetching` says how many chunks are whole in the side file, written
    after each chunk is on the disk. Those chunks go into `Opening::held`, so the object is still checked
    as a whole. If the object was written meanwhile, or the side file is not its chunks, the object is
    fetched whole. The object a download stopped in is fetched first: until 2026-12-24 an object ahead of
    it that was refused or fetched took the side file away, which the bench run of that day showed (nine
    objects under other keys, and `0 taken up again`).
  - A chunk holds 20 bytes less than its sealed size (`seal::CHUNK_OVERHEAD`), so a file is one chunk more
    than its length divided by `--chunk-kb` suggests when it is an exact multiple: 16 MiB is 33 chunks at
    512 kB, and a node that takes 32 refuses it. The refusal names the file's number of chunks.
  - A second device joins with keys of its own (2026-12-24, `hsp_client::keys`, `key-management.md`
    section 5a). `enrol` on the first device makes the roster and shows the recovery key once; `request` on
    the new device prints its public keys and their fingerprint; `admit` on the first, given both, adds it
    and wraps the namespace key to it; `join` on the new device checks the roster and takes its key. The
    roster and the envelopes are two objects in a reserved range of numbers, which `push` and `pull` pass over.
  - A file a device fetched and did not change is not stored again by its `push`; changed, it becomes the
    next generation of the object it came from.
  - `members` lists who is on the roster and the root generation each last signed. `revoke` takes a
    device off and begins a new key epoch; the state holds every epoch's key, new files are sealed under
    the newest, and a file is opened with the key of the epoch its manifest names. `recover` signs a new
    device in with the recovery key, typed at the terminal. `check` reports when a member signed a newer
    root than the node answers.
  - `new-recovery` names a new recovery key and begins a new epoch.
  - `repair` puts the roster, the links and the newest key's envelopes back after a device with a session
    wrote over them. Each device keeps a copy of the roster for this.
  - What it leaves out: ending a revoked device's session at the node, the keys are
    files, and two devices can pick the same number for a new object (the second is refused).
  - Tested on loopback only, against the test node on the engine in memory. Not run against a device.
- No platform shell exists. The platform decisions that block one are unchanged.

## 3. How the extension maps to HSP

| What the system asks | What the client does |
|---|---|
| List a folder | Reads its local index, refreshed by `LIST_OBJECTS` since the last known root generation; names come from decrypted manifests |
| Open a file that is not on the device | `GET_OBJECT`, verify each chunk and the Merkle root, decrypt, hand the system the contents |
| Create or change a file | Encrypt as `key-management.md` section 2, `BEGIN_PUT`, `PUT_CHUNK`, `COMMIT_OBJECT`; report the item as uploaded only after the commit is acknowledged |
| Rename or move | A new manifest for the same object (a metadata-only generation is the plan; `hsp-sync` sends the bytes again, because every generation is sealed for itself) |
| Delete | `DELETE_OBJECT`; the system's trash maps to a snapshot-backed recovery period |
| "Keep on this device" / "Free up space" | Pin or evict local plaintext; the index entry stays |
| Signal changes from other devices | The node notifies on an open connection; the client refreshes its index and tells the system which items changed |

## 4. Keys on the client

The device identity key is created in the platform's hardware-backed key store where one exists and never leaves
it. Namespace keys are kept in the platform key store. Decrypted file contents exist only in the extension's
storage that the system manages, under the platform's own file protection.

## 5. Behaviour the user must be able to rely on

- A file shown as uploaded is committed on the node's primary (and, where shown so, replicated).
- A file opened offline is either available (pinned or cached) or clearly not; nothing appears to open and then
  turns out empty.
- Two devices changing the same file produce two versions and a visible conflict, never a silent overwrite.
- Signing out or revoking the device removes its keys and its cached plaintext.

## 6. What each platform requires outside the code

Each extension needs the platform vendor's signing and, on the phone and desktop stores, distribution through the
vendor's channel or its approved alternatives. This is a product and release matter and is listed here so that it
is planned: it is the part of the storage product that does not run on heqk.

## 7. Open

- ~~Whether the core's QUIC or the platform's own QUIC stack is used on Apple systems~~: closed 2026-12-16.
  HSP is carried inside HTP v2 (ADR 0078 amendment 1), so no platform needs a QUIC stack.
- Photo backup on phones (background execution limits differ per platform).
- Linux desktop integration.
- The exact mapping of the system trash to snapshots and retention.
