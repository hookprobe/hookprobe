<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0097 — The root secret of a cloud machine lives on its own disk

**Status:** 🟡 **Proposed 2026-12-29.** The operator decided the place of the secret (D1) and the way of the first certificate (D5) the same day. The rest is the
kernel session's proposal. Built the same night and tested in QEMU, and on a real A1 on 2027-01-01 (below).
**Amended 2027-01-01** (A1, operator): what a machine has to keep lies on a second disk. Built the same day, tested in QEMU, and on a real A1 on 2027-01-01 and 2027-01-02 (below).
**Extends:** [0051](0051-mission-control-https.md) D3 (the TLS key comes from the device's root secret and is never stored) and
[0068](0068-heqk-x86-64-port-boot-trust-entropy-isolation.md) D3 (a cloud machine without a vTPM). **Keeps:** no account and no cloud service is needed.

## Context

Every key of a device comes from one root secret. On a CM5 it comes from the chip. A cloud machine such as the Oracle A1 has no such chip: no vTPM, and Secure Boot is
off (measured, `os/kernel/tools/oci-a1/README.md`). Without a root secret heqk refuses HTTPS there, because the only other key would be one that everybody knows.

Since 2026-12-29 heqk reads, writes and flushes the disk of a real A1: 30 starts, each found what the one before had written.

Three places were compared:

| Place | For | Against |
|---|---|---|
| **The machine's own disk** | works without an account, on every cloud and at every start | a copy of the disk is a copy of the key |
| The cloud's key service | a copy of the disk alone is not enough | needs the service to start, and code for each cloud |
| Typed in at each start | nothing secret on the disk | after every restart the machine waits for a person |

## Decision

### D1. On its own disk, drawn at the first start

32 bytes from the hypervisor's random numbers (`arch_aarch64::smccc`, the TRNG of Arm DEN0098), never from a clock or a counter. If the
hypervisor gives none, there is no secret and no HTTPS. **The secret is never part of an image.** The build of an image fails if the place is not empty.

### D2. A partition of its own, two copies

- A small partition of 1 MiB with a type of its own, behind the boot partition. The kernel opens this one for writing and no other. The boot partition stays read only.
- Two copies in different 4 KiB blocks, each with a version and a checksum. The kernel writes the first, flushes and reads it back, then the second.
  Only after that is the secret used, so a power cut never leaves a key that was already shown to somebody and is then gone.
- **Drawn only if both copies are empty,** which means all zero. One good copy repairs the other. If neither is good and the place is not empty, the kernel says so and
  HTTPS stays off. It never draws a new secret over a damaged one: a disk error must not change the machine's identity without a word.
- **One exception: the first copy is damaged and the second is still all zero.** Then the power went during the very first write. The secret was never used, because both
  copies are written before the first use, so a new one is drawn (software factory, #3299).
- **The disk is laid out once, for everything that is planned:** boot, secret, programs with their data (the website), and records. heqk never writes partition tables, and an
  image with a new layout replaces the disk and the secret with it. **Changed by A1:** all but boot stand on the data disk, and heqk writes one partition table, once, on an
  empty data disk, on the owner's word. It never writes one on the system disk. Partitions that nothing uses yet cost little: an empty 8 GiB disk with four of them is a 512 KiB file
  (measured by the software factory). The sizes are fixed together with the Conductor, who stores the records.

### D3. What it is used for

The same derivation as on a CM5, with a label of its own, so that no key of a cloud machine can equal one of a device. **It is a software key,** and Mission Control and
the list of cryptography say so (0068: never "hardware-rooted").

### D4. A copy of the disk is a copy of the key

This holds for backups, clones and images made from a machine that has started. Whoever can read the disk can pretend to be this machine. Then:

1. stop using the certificate and have it withdrawn by whoever signed it;
2. empty the partition while the machine is stopped, so that the next start draws a new secret;
3. ask for a new certificate.

**An image for others is made only from a build, never from a machine that has started.**

### D5. The certificate stands beside the secret

`certreq::request` makes the request with the key; the owner has it signed and gives the certificate back; `certreq::accept` refuses one that was made for another
key. The certificate is kept in the same partition, since the boot partition is never written. `MCTLS.CRT` on the boot partition is still read, for a
machine that is prepared from outside. If both fit the key, the one in the partition wins, because it is the newer way.

**The first certificate comes in over the serial console.** The kernel prints the request there, and the owner pastes the certificate there. Only somebody with rights
in the cloud account reaches that console, nothing of it crosses the network, and nobody has to sign in before HTTPS exists. Later ones go through Mission Control.

After the paste the kernel prints the SHA-256 of the certificate it took, and the owner compares it: `accept` checks the key, not the signer's signature, so one wrong
character in that part would otherwise show only in the browser. The port has no flow control; whether a paste of 1.5 to 5 KB arrives whole at Oracle is not tried yet.

This is a narrow exception to [0059](0059-secure-configuration-management.md), which compiles serial input out of production images. It holds for `cloud` builds only.
The port takes two things: the line `certificate <name> [<name> ...]`, which prints a request, and a certificate for the key of this machine, which `certreq::accept` checks.
Both are worked on in the isolated HTTPS process, not in the kernel. It is no shell and changes no setting. On a CM5 and every other
device serial input stays out of the image.

## Consequences

- One machine has one disk with its own secret (from A1 on: one data disk). Two machines never share a disk.
- Replacing the boot disk with a new image loses the secret. An update that keeps it needs two boot slots on a cloud machine, as on a CM5; that is not in this record.
  **Changed by A1:** the secret is no longer on that disk.
- The system disk (`tools/oci-a1/mkdisk.sh`): boot 256 MiB. The data disk (`hal::gpt::Layout`): secret 1 MiB, programs 2 GiB, records the rest, at least 8 GiB (Conductor, #1815). An empty disk is an image file of 5.5 MB with the loader in it.
- `efiboot` names the partition it started from, so that a second disk with the same layout is not taken for the first. A copy of the same disk attached as a second volume has the
  same numbers and cannot be told apart: do not attach one.
- The certificate has two copies too, 64 KiB behind the secret. A new one is written over the older copy first, so a power cut leaves the last one. At most 4,060 bytes, one certificate, no chain.

## How it is proven

1. **Model:** first start draws a secret, second start finds the same one, with power cut after each single write in between, the very first one included.
2. **Model:** one damaged copy is repaired, two damaged copies stop HTTPS and draw nothing, and a machine without random numbers gets no secret.
3. **Image:** the build refuses a disk whose partition is not empty.
4. **A real A1,** with the operator's yes: two starts, the same public key both times, then a certificate pasted through Oracle's console connection, its SHA-256 compared, and a browser.

**State 2026-12-30:** 1 and 2 are host tests of `heqk-rootsecret`, and `tools/oci-a1/disk-gate.sh` does the same on a disk in QEMU over seven starts. 3 is in `mkdisk.sh`.
`tools/oci-a1/cert-gate.sh` asks for a certificate over QEMU's serial port, has it signed by an authority made for the test, pastes it, and reads Mission Control over HTTPS as a
client that trusts only that authority, before and after a restart. 4 is open.

## Answered, and left out for now

1. **The first certificate comes in over the serial console** (D5): yes (operator, 2026-12-29).
2. **A copied disk is not noticed by the machine.** It could keep the identity that the firmware gives and refuse to start HTTPS on another machine. That also stops a
   machine that was restored from a backup, until its owner empties the partition. As proposed, this is not built now; D4 says what to do after a copy.
3. **What goes into an image, and how a running machine is changed** (operator, 2026-12-30): an image never holds a secret. Daily changes go through `hsh` or Mission
   Control. Typing on the serial console exists on the cloud machine only, for its set-up and for recovery.

## A1. What a machine has to keep lies on a second disk (operator, 2027-01-01)

**Why.** With one disk, a new image replaces the secret, the certificate and all data. Then a machine cannot be updated or made again without losing what only it has.

**Decided:**

1. **The system disk holds only what is in an image.** It can be replaced at any time.
2. **The data disk holds the rest:** secret and certificate, programs with their data, records. An update never touches it, and it can move to a new machine. D1 and D3 to D5
   stay as they are; in D4, "the disk" is now the data disk.
3. **It is known by partition types that an image never contains.** `mkdisk.sh` refuses to build an image that has one. heqk stops, and says why, when it finds two sets, or one
   on the system disk and one beside it.
4. **Without a data disk there is no HTTPS,** and the console and port 80 say "no data disk". The secret is never put on the system disk instead: the next image would throw it
   away without a word. No machine in use has the old layout, so nothing has to be carried over.
5. **heqk is updated by replacing the system disk, for the start.** That takes a stop, and a person with rights in the cloud account. Two system slots with a trial start, and a
   loader that checks the signature of what it starts, come later. `efiboot` checks none today, so the rights in the cloud account are what protects the system disk.
6. **The order:** data disk, a store with two places for each package, public pages, system slots.

**Who lays out a new data disk** (software factory and kernel session, 2027-01-01). A cloud gives an empty one. heqk lays it out, never by itself: an empty disk that was attached
by mistake would otherwise get a new secret, and the machine a new identity.

- **Offered** only when no disk holds data and exactly one disk is there beside the system disk. The console shows its size, and says that the machine gets a new identity and that
  this is the wrong disk if it had one before.
- **The word** is `new identity <size in MiB>`, typed in the same visit as the first certificate. The size is in it, so that nobody confirms by habit. Then the machine starts again.
- **Empty** means: the first MiB, the place of the secret behind it, and the last MiB are all zero. A sector that does not read is not empty. A disk whose tables were wiped and
  whose secret is still there is refused.
- **A power cut:** the second table is written first and flushed, then the first one, its header last. All numbers of the table come from one random seed, which stands in both sectors of
  the second table. So a layout that was begun is known exactly: every sector is zero or what this seed and this size give. It is finished with the seed on the disk. A sector torn inside
  itself is neither, and the disk is refused: attach a new one.
- **A data disk with a damaged table is never called empty or foreign.** heqk says that it may be the data disk of this machine and must not be replaced, and offers nothing. It is known
  by a table that does not check out, by our types in the second table, or by the secret in its place. Repairing it is not built.
- **The seed is public.** Nothing secret may come from it; the root secret draws its own random numbers at the next start.
- **When heqk looks for disks:** at the start, where it waits up to 10 s if there is no second disk at all, and on the owner's word. Never on a timer: a disk that does not answer costs 20 s
  and ends the controller, for both disks.

**Two places for the pages of a website** (software factory and kernel session, 2027-01-01; `hal::pagestore`). In the partition for programs, its first 64 MiB stay for installed programs (ADR 0095);
behind them lie a table and two halves of 32 MiB.

- A new package goes into the half that is not served, in pieces and hashed on the way. Then the disk is told to keep it, it is read back and hashed again, its signature is checked, and only then
  does the table name it. One sector decides, so a power cut leaves the old pages or the new ones.
- Visitors on their way keep the package they began with. The next update waits until nobody reads from the half that it needs.
- The package before stays as the way back until the new one has proved itself (`worked`). From then on nothing older goes in or comes back: to return to older pages, sign them again with a higher number.
- At each start the whole package is checked, and each page once more while it goes out: its last piece is sent only if its sum is right, so a visitor never takes a damaged page for a whole one.
- One partition at most is open for writing, and only while something is written there. Before, the one with the secret stayed open.
- **Who signs** (operator, 2027-01-01): the operator, with a key that signs pages and nothing else. It is not a slot of `trustkeys`, where an empty slot means the boot key: without this key no
  package is shown. The file is 8 KiB with both signatures, Ed25519 and SLH-DSA-SHA2-128s, then the package (`heqk_site::signed`, `heqk-sign pages`). The signatures are over its front, which holds the
  sum of every page, its length and its generation; the generation is the version in the table. The operator's two public halves are in `sitepages.rs`; the tests use a key that their build makes.
- **The package says which website it is:** its names are signed with its pages, at most eight. A package without a name is not shown. It is shown under the first one; the others lead there (301, asked again each time), so that nobody finds a page twice. So the order of the names has a meaning, and the website's certificate has to hold all of them: without that a browser never gets as far as being led on.
- **One package can hold two websites,** for example a website and its documentation (2027-01-02). They are signed once and change together. The second has names and header lines of its own, and its
  pages lie below `/~other` in the package. That is no address: a page of one website is never shown under a name of the other, and the kernel checks that itself for each answer. A form belongs to the
  first website. Both together have at most eight names and 32 MiB. A kernel from before this refuses such a package.
- **Only damage takes a package away at a start.** One that is whole on the disk was proven before it was named. If a kernel still cannot show it, the kernel is older than its format or its key, for example
  after a return to an older system. Then no website is shown and nothing is written, and the next kernel finds the package again.

**Visitors and the owner** (software factory and kernel session, 2027-01-01; features `visitors`, `mcserve/doors.rs`). Both come to port 443 of the same address.

- **A connection comes in at one of 80 doors.** Its first message says in clear which website it wants. A name from the signed package: a visitor. Any other name or none: Mission Control, which takes
  the connection over unread. After that a request for the other side's name gets 421, in both directions.
- **They share no limit but the doors.** Visitors have TLS servers of their own, processes from the same image, each with its own memory and 8 places. There are up to 8 of them, so 64 visitors at a time; one starts when
  the places before it are taken, and is not given back. A fault in one ends the sessions of its 8 visitors and none of the owner's. One address has at most 8 doors that wait, so 8 are left for somebody else. When all are taken, the connection that has said nothing for
  longest is closed, after one second at the earliest, and before all others one that has not even answered heqk's first packet: such a sender's address can be invented, so one sender is enough to take
  many doors. That can still make the owner wait for some seconds. **The network rules of the machine are part of the protection:** in front of a proxy, only the proxy's addresses may reach port 443.
- **Slow visitors give way.** Who takes less than 8 KiB a second of an answer falls behind; 30 s behind is the end, and 5 s if somebody waits for the place.
- **Each side has a key and a certificate of its own.** Strangers reach the visitors' TLS server first, and whoever breaks into it then has the website's name and not
  Mission Control's. Its key is made from the same root secret under another label and is never written down. The request comes with `website certificate <name> [<name> ...]` at the serial console; a
  pasted certificate goes to the side whose key it is for, and is kept in two places of its own. **Without it nobody sees the website,** and it is never shown with Mission Control's certificate.
- **A new website gives the memory of the old one back.** A page server that cannot be ended is said once on the console and not tried again: its memory is lost until the next start, and the website
  goes on. The console says after each change how many pages and address spaces are in use.
- **The request is read in a process without network, disk and system calls** (`el0-pages`), and no byte that goes to a visitor comes from it. It says six numbers: a status, which page, how far the
  request went. The kernel writes the answer from the front that it has proven. Whoever takes the process over can show other visitors a wrong page of this website, and no word of their own.
- **Behind a proxy all visitors have the same few addresses.** So there is one limit for new visitors together (64 at once, 32 a second), and none for each.

**The owner brings a new website** (software factory and kernel session, 2027-01-01; `kernel/src/siteapi.rs`, `/api/site`). Over Mission Control, without a restart.

- **Who may:** a signed-in owner, from Mission Control's own page, who gives the owner key once more at the beginning. That is not enough to show anything: both signatures have to be right, and no machine
  has the key for them. So somebody who takes over Mission Control cannot change the website, only fill the half of the disk that nobody sees.
- **Nothing of it is kept in memory but a few pieces.** Each (2 KiB at most) goes to that half, in order. Up to eight may come before their turn, so a browser can send over several connections at
  a time: one after the other, 14.5 MB took 273 s on a real A1, one way there and back (33 ms) for each piece. One upload at a time; a new beginning gives the last one up and says so. While one is being checked, none can begin.
- **The old website stays until the new one is proven,** and for good if anything is wrong with the new one. `GET /api/site` says how the last one ended, in words for people.
- **A page on its way arrives,** also when the website changes meanwhile. The new website has proved itself when one of its pages has gone out whole.
- **heqk goes on answering while it checks:** the front and both signatures in one turn, then 16 KiB of the pages in each. The console says how long all of it took and the longest turn: on a
  real A1 (2027-01-02, 14.5 MB, 1,241 addresses) 0.9 s in all and 33 ms. At a start the whole package is checked before anybody is answered.
- Mission Control has a page for it (Website). Not built: a right for a program to bring articles (ADR 0095).

**Open, for the kernel session:**

1. **A disk that is attached while heqk reads or writes: not tested.** QEMU 8.2.2 cannot show it: it hangs in its own `device_add` while the machine runs and hands on no request. heqk waits
   20 s for an answer and then gives the controller up, for the system disk too, so a real controller that pauses as long would end the same way. **Oracle attaches a paravirtualized disk only while the machine runs** (tried on
   2027-01-01). heqk kept running there, with nobody using its disks. So: attach a disk before the machine has work, and restart it then.
2. **What ends a trial start that hangs?** The loader stops the firmware's timer. Whether the A1 names a watchdog in its tables is not known. Needed for system slots only.

**How it is proven,** on the model, every night (`cloud-image.yml`). `disk-gate.sh`: a new system disk with the same data disk has the same secret; no data disk, two of them, and places for data on
the system disk give no secret and write nothing; a data disk that comes 1.5 s later is found (QEMU stands still while it is plugged in). `cert-gate.sh`: an empty disk is laid out on the right word only, `sgdisk` finds no fault with the table,
one that was begun is finished, and after a new system disk HTTPS answers with the same key and certificate. With `SITE=1`: the website and Mission Control
each answer under their own name only, and ten websites one after the other leave no page and no address space behind, the website has its own certificate before anybody sees it, neither 64 visitors who ask nothing nor 40 silent connections keep the owner out, and 8 visitors who take a page of 1 MiB slowly do not make the next one wait, and 64 of them not for long. The owner brings the next website over HTTPS and it is shown without a restart; one signed with another key, one with another number
and one with a changed letter are refused and the old one stays; after a restart the new one is there. Not shown there: doors for a second address, because the emulator gives every connection the same one. Host tests in `hal`: a cut after every write and in every order that the
disk may choose. **The data disk of another machine is not noticed:** it brings that machine's identity with it, which is what makes moving possible (D4).

**On a real A1** (2027-01-01, with the operator's yes; image of commit `e7f91e1f3`, then of `611e4e5ac`). An empty disk of 50 GB was refused on a wrong size and laid out on the right one. The machine
drew its secret, gave a request that OpenSSL accepts, refused a certificate for another key, took the right one and answered over HTTPS with it, without a restart. After a restart, after a
stop, and with the system disk of the later image: the same key and the same certificate, and nobody typed anything. Not tried there: a power cut while the disk is laid out, a certificate
from Cloudflare, two data disks.

**With a website, on a real A1** (2027-01-02, with the operator's yes; image of commit `07d0ecded`, 20 minutes). A package with two websites, 14.5 MB, signed with the operator's own key. With a new
system disk the machine was the same, and nobody typed anything. All 1,241 addresses came byte for byte as signed, each under its own name, in 20 s, and again after a hard stop. 64 visitors and 40 silent
connections: the owner was in after 1.3 s. Behind 64 visitors who take a page slowly the next one waited 0.3 s. A change of the website while it ran: a visitor read 1,028 pages meanwhile, and none was
missing; 3,595 pages of memory in use after it, as many after a package that was refused, none lost. A package signed with another key was refused. A restart took the website away for 21 s. Not tried
there: a proxy in front, a certificate from Cloudflare, heqk updated over the network, several good changes in a row, the pieces over several connections.

## A2. Messages from a form on the website (software factory and kernel session, 2027-01-01)

**State:** built for the image of a cloud machine (`visitors`), and tested in the emulator of that machine. On a real A1 (2027-01-02): no form before there is a key, a message read word for word by the
owner and by no other session, the sixth in an hour from one sender refused and another sender not, all of them there after a restart and after a hard stop. The key took 25 s to make.

A visitor can write to the owner of the website. heqk sends no e-mail: the messages lie on the machine, and only the owner key opens them in Mission Control.

- **Receiving.** One address, `POST /contact/send`, one kind of body (`application/x-www-form-urlencoded`), at most 25 KiB. Not from a page of another website (`Origin`).
  There are four buffers. A buffer is taken only when the head is complete and the length is allowed, and given back after 10 s. If all are taken, a sender who has more than one gives up the oldest of them; if there
  is no such sender, whoever has had theirs longest and for more than 2 s gives way. Whoever gets none is asked to try again in a moment.
  Programs that read a form are started ten a minute for one sender, and for all together ten in a row and then one a second. Each start counts, whatever comes of the form.
- **Answering.** The browser is led (303) to one of three pages of the signed package: `/contact/sent/`, `/contact/again/` (something has to be corrected, `#name` and so on says what) and `/contact/later/` (it was
  **not** received: `#limit`, `#full`, `#busy`, `#off`). A reload does not send the form again. A website without all three pages takes no forms, and the tool that packs it refuses a package with only some of them.
- **Reading.** The form is read by a program that is started for this one form and ends after it (`el0-form`). It has no network, no disk and no memory of anybody else's message. The kernel checks what it says
  again with the same rules: who takes the program over can say nothing that a stranger could not have sent as a form.
- **Closing.** Each message is closed with a key of its own from X-Wing (X25519 and ML-KEM-768 together) and ChaCha20-Poly1305, and bound to its number.
  - The public half of the machine's key pair is under a MAC from the root secret, and is read from the disk and checked before each use. If it is not right, no message is taken, and Mission Control says so.
  - The private half is closed under the stretched owner key and the root secret together, with a salt of its own. What the sign-in computes is of no use here.
  - There are two copies, and a change writes the new copy over the spare one before both become the same. A power cut at any step leaves a whole copy. If one is damaged, the next start writes the good one over it.
  - **A cloud machine keeps its owner key in `OWNER.TXT` on the system disk,** so a new owner key comes with a new system disk, and Mission Control refuses to change it there. The messages are then still closed with the
    former key: the owner types the new and the former one once, and the kernel closes the private half with the new one. If a cloud machine has a lasting owner journal one day, the change of the owner key has to do this
    itself, before its record: stretch the three keys at the start, write the copy for the new key, then the record, then make both copies the same.
  - **Another owner key keeps the pair.** Who knows the former key and has an old copy of both disks can still read messages that come in later. An owner whose key somebody else knows makes a new pair; the messages
    until then are lost with the old one.
  - Each message names the key pair that closed it, by a number that rises with each new pair. At each start, and after a new pair, the machine deletes the messages of earlier pairs, also when the power went in
    the middle of it. It never deletes those of a later pair: then the key on the disk is an old copy, and not the message.
  - A cloud machine has no factory reset yet. Once it has one, it wipes the two copies first, then the messages.
  - In the kernel the private half lives in memory for 15 minutes without use at most, and goes with the session and with a change of the owner key.
- **Who loses the owner key loses the messages.** Also with a passkey, the owner key has to be typed to read them. Date, size and "answered" can be read without it; the name of the sender cannot.
- **Keeping.** 64 MiB behind the two places of the website, in the same partition: about 4,800 messages of up to 2,000 characters. Nothing unread is ever overwritten. Mission Control warns from 80 %, and when it is full, the
  visitor is told that the message was not received.
- **Limits.** 5 an hour and 10 a day from one sender, 30 an hour and 100 a day from all. Who the sender is, Cloudflare says in `CF-Connecting-IP`. A visitor who brings that line along is refused
  there (403, error 1000; measured on 2027-01-02, its documentation does not say so). But a program of any other customer of Cloudflare can write it, and comes from the same addresses. heqk uses it to count and for nothing else, so it needs no setting: whoever gets past the proxy and invents an address is at most one more sender, and the limits for all hold as they do without the line. What
  such a visitor can do is keep somebody out whose address they know: use up their five messages or their ten tries a minute, or take their place while all four are in use. The network rules stop that only for those who do not come through Cloudflare.
  A company or a mobile network behind one IPv4 address is one sender, so its sixth message in an hour is refused. Without the line only the limits for all count. **Six senders can still use up an hour for everybody,** so a
  limit for `/contact/send` at the proxy remains a good idea. The address stays in memory and is written nowhere.
- **Deleting.** 90 days after the answer, and after one year at the latest. By age only while the clock has gone on evenly for an hour: a clock that jumps, or is not trusted, deletes nothing, and Mission Control says so.

**How it is proven so far:** host tests cut the power at every write and every flush, with any part of what was not flushed on the disk, for the messages and for the key pair; the three examples of the X-Wing draft (version 10)
come out the same; a fuzz target reads any form, any word of the reader and any store.

## A3. The day on which the data disk is lost (operator, 2027-01-02)

**Status:** the operator has approved the recovery file, and that the nightly copy also holds the customers' keys and the data of installed programs. How, below, is the software factory's
proposal. **Built:** the three requests with which pieces of a copy go to the database, are read and are deleted (`os/kernel/idstore`). **Not built:** everything else.

**Why.** The messages of A2 are closed for a key whose private half is closed under the owner key **and the root secret**. The root secret lies on the data disk (A1). So a sealed copy of the
messages kept elsewhere could be opened by nobody once the disk is gone. The same holds for the key of each customer (ADR 0092 D9) and for what an installed program keeps (ADR 0095 D2).

| | |
|---|---|
| The recovery key | A key pair (X-Wing, as in A2), made in the owner's browser at the set-up. **The owner saves the private half as a file. heqk never gets it,** except on the day it is needed |
| The public half | Goes to the machine with the owner key as proof, and lies there under a MAC from the root secret, as the public half of A2 |
| Each night | heqk seals the contact messages, the customers' keys and the programs' blocks for the public half, and puts them into the database in pieces of at most 5,240 bytes |
| Whole or not | Each copy is a set of its own. Piece 0 is written last and names the number of pieces and the digest over all. A set without it does not count. The older set is deleted once the newer one was read back whole, and not before |
| After a loss | A new machine with a new root secret and the same database. The owner gives the file, once. What comes back is sealed anew with the new secret |
| What the owner sees | How old the last whole copy is. Without a recovery key Mission Control says so, and goes on saying it |

**What stays out of the copy:** the evidence graph, the event store, and the note of who was erased from them (ADR 0089). They promise that an erased device is gone within 28 days, and a copy in a database
with backups of its own could break that. After a loss they begin empty.

**The request** (`/api/recovery`; a machine without it shows nothing). Written down so that the page and the kernel can be built at the same time:

| | |
|---|---|
| `GET` | `set`, `public_sha256` (64 digits, or `null`), `since` (seconds since 1970); `copy`: `state` (`none`, `waiting`, `running`, `whole`), `at` and `public_sha256` of the last whole copy, `why` it waits; `back`: `null`, or `done` and `of` in pieces while a copy is brought back, and `why` it stopped |
| `op=set` | `public`: the 1,216 bytes in base64url without padding, 1,622 letters. `instead`: the `public_sha256` that it takes the place of, empty if there is none. Another one is refused, so that two windows do not overwrite each other |
| `op=remove` | No copies from now on, and the ones in the database are deleted at once. Also the way for an owner whose file somebody else has: remove, then set a new one |
| `op=back` | `secret`: the 32 bytes of the file, 64 digits. Only on a machine that has no message, no customer and no program's data. heqk opens the copy with it, wipes it, and goes on with the same public half |
| Every `op` | Needs `owner_key` |

- **The first copy begins at once** when a key is set, not in the following night. Until it is whole, the older copy stays, and the older file opens it. `copy.public_sha256` says which file that is.
- **The owner can try the file at any time,** and the page does it alone: it makes the public half from the file and compares its SHA-256. Nothing leaves the browser.
- **The file leaves the browser in one case only:** `op=back`, over the machine's own TLS.

**What it does not do**

- **Up to a day is lost,** and the sign-in of a customer whose list is newer than the copy of its note raises the alarm of D9. That is meant so: an old note must never let anybody in who was removed.
- **Deleting a customer is final later than before.** ADR 0092 D9 says that destroying the key makes every copy unreadable, backups included. Now the key is in the copy too. heqk deletes it there the
  same night, and the database's own backups keep it until they expire. So how long those backups live is the longest time a deletion takes. The notice about privacy has to say that number.
- **Whoever has the file and can read the database reads everything in the copy.** The two must never lie in one place. The file alone opens nothing, and the database alone opens nothing.
- **A lost file cannot be replaced from the copy.** The owner makes a new pair, and the next night's copy is for the new one.

**Gates:** a copy broken off at every piece never counts; a changed, a missing and an exchanged piece are noticed; a set for another recovery key does not open; a round on a machine with a new root secret
brings back every message, every key and every block.
