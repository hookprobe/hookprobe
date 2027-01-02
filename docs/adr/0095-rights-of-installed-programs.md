<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0095 — What an installed program may do: rights in the manifest

**Status:** ✅ **Accepted by the operator 2026-12-29**, all three points at the end, proposed by the Conductor the same day. Who may sign stays as it was (D7). The kernel session has reviewed it the same day: no rule changes; the two sentences it asked for are marked below. Direction from the operator, the same day: users want to install programs of their own
on heqk, and it must be easy to write one. The kernel session agreed to the split of the work and asked that **rights come before
installing without a restart.** Nothing is enforced yet: `os/kernel/**` belongs to the kernel session.
**Extends:** [0074](0074-heqk-signed-workload-loader.md), whose D4 leaves rights to a later record. **Keeps:** [0023](0023-enforcement-separation.md)
(only `decide()` enforces), [0044](0044-zero-linux-rpi-native-cm5.md) and 0047 (no Linux, no containers, no guest).

## Context

A signed program (`HQW1`) runs in memory of its own and gets what its built-in host gives it. The host knows it by name. For a program
that the kernel does not know, somebody has to say what it may do. Three rules from the kernel session and the software factory:

- A right must be something **the kernel can check without trusting the program.**
- The first user is the page server. It needs exactly two rights: its own exchange memory, and the front of one data package.
- A program that is not ours must never delay the network, Wi-Fi or detection.

## Decision

### D1. Nothing by default, and only from the signed manifest

Rights stand in the manifest, under the package's signature. The kernel gives those and no others. A program has no way to ask for more while it runs.
An unknown right refuses the whole package. A right that this kernel knows and cannot give yet does the same *(kernel's review)*: `Web` above 60 KiB is one today. A kernel from before this record refuses any package with rights, because it finds a reserved byte that is not zero.

### D2. Six rights in format 1, and a seventh in A1

| Right | Amount | What the kernel checks |
|---|---|---|
| `Io` | 1 to 16 pages | Maps so many fresh pages into this program only. Every other right needs it |
| `Front` | 1 to 1,024 KiB | Maps the front of **the data package of the same name**, read-only, and compares the length with the package's own bounds |
| `Web` | 1 to 1,024 KiB an answer | Passes on requests under D3 |
| `Store` | 1 KiB to 16 MiB | Reads and writes by number inside the program's own area; the kernel adds the program's identity itself |
| `Timer` | every 10 s to 24 h | Calls it no earlier |
| `Memory` | 64 to 2,048 KiB | Maps so many empty pages beside the program, never executable |

**A large answer goes over in pieces** *(kernel's review)*: `Io` is 64 KiB at most and `Web` up to 1 MiB, so an answer may take several calls, each with its own budget. A program must be able to go on where it stopped.

The numbers are first values. The kernel session may lower them when it has measured the memory.

**The sixth, `Memory`** *(operator, 2026-12-30)*: data memory beside the 1 MiB of the program itself, zero at each start.

| | |
|---|---|
| Why | The program that publishes articles keeps 446 KB and needs about 1,000 KB at most (website of 30 December, 268 articles). With its code and stack that is more than 1 MiB |
| What the device has | A CM5 in use takes 3.4 MB of the 134 MB for programs and page tables (`/api/health`, 30 December, one hour of load before it) |
| What the kernel does | Maps the pages into this program only, never executable. All programs together get 16 MiB at most. When that is used up, the start is refused with this reason |
| What the owner sees | The number, in the list of rights, before the owner agrees |
| What it costs a program that fails | It gives the memory back like all its other pages |

**What `Store` and `Timer` do** *(built in the bench feature `apps`, tried in the emulator; not yet on a CM5)*:

| | |
|---|---|
| Unit | A block of 4,032 bytes, by number. The program has no path to the disk: it ends its call with a wish, the kernel does it and calls the program again |
| Sealed | With a key from the device's secret, the program's name and random bytes. Another program, another block number or another device cannot open it |
| Power cut | Each block has two places. After a cut the old content is there or the new one |
| Damage | The program is told "damaged", never given an older content in silence. **Not covered:** someone who writes back a whole older copy of the disk |
| Stays | Over a restart and an update |
| Goes | With the removal of the program and with a factory reset: the random bytes are erased, without which nothing opens the rest |
| Limit | One request has 40 ms on a CM5 with all its blocks (first value, to be measured). A program may write 8,192 blocks a day |
| Clock | The first call comes one period after the start. The program is given the time, or 0 while the device does not know it |

**Never a right in any format:** another program's data, keys, raw network frames, the rules, a change of settings, the update of the system.
**Later, each with its own decision:** reading events, a place in the home or car hub. A connection to the outside: **one, to one address that the owner has entered** (A1).

### D3. A program's web page is a stranger to Mission Control

A page from the same address as Mission Control could act as the owner who is signed in: read, block, change. So, for every answer of a program with `Web`:

1. **The kernel writes the head of the answer, not the program.** The program gives a status from a short list, a content type from a short list, and the body.
2. The kernel adds `Content-Security-Policy: sandbox allow-scripts allow-forms` with no `allow-same-origin`. The browser then treats the page as a stranger, whatever else goes wrong. No `Set-Cookie` and no redirect.
3. **The program never sees the session.** The kernel checks the sign-in first and takes out cookies, tokens and the owner's address. The program learns: signed in, the path after its own name, the method, the body up to its limit.
4. **A stranger's page does not get the session cookie either** (`SameSite=Strict`), so it could not call its own program. The kernel therefore puts a ticket into the address: `/app/<name>/<ticket>/`, random, made when Mission Control opens the page, good for this program and this sign-in only, ended with it. It opens nothing under `/api`. The same policy line allows loading and sending under this one address only, and no `Referer` is sent. Answers under a ticket, and only those, may be read by a page without an origin.
5. Mission Control's writes already need its own `Origin` and a form token. Both stay as they are.
6. A page shows in Mission Control in a frame, with the program's name outside the frame, so a program cannot pass for Mission Control.
7. **The kernel answers under `/app/` only to the frame.** A request that the browser marks as a page of its own (`Sec-Fetch-Dest: document`), or does not mark, is refused. Inside the frame, Mission Control's own policy (`default-src 'self'`) stops the page from leading itself to another address. Opened directly nothing would stop it, and it could take along what it knows. Mission Control's policy also names `frame-src <own address>/app/`, so that the frame shows programs and nothing else (software factory).
8. **No `GET` under `/api` changes anything.** A program's page can lead itself to such an address; the request arrives without the session.

**Tried in a browser 2026-12-29** (Chromium 159, a stand-in server on the build host, not heqk, over plain `localhost`):

| What a hostile page tried | Sandbox line alone | The whole of D3 |
|---|---|---|
| Read Mission Control, cookies or stored data; open a window; move the outer page | Refused | Refused |
| Read `/api` | Refused | Never sent |
| Write to `/api` | Arrives, without the session cookie, `Origin: null` | Never sent |
| Load from another program's address or from outside | Arrives | Never sent |
| Lead itself to an outside address, in the frame | Refused | Refused |
| The same, opened directly | **Leaves with its data** | Page refused by the kernel |
| Call its own program with its ticket | Works | Works |

**The software factory tested the same on its own** the same day, in Chromium 141, Firefox 142 and WebKit 26 (Safari's engine), with the same result and the same gap. It proposed to ask for `Sec-Fetch-Site: same-origin` too. That is not taken: a link from one page of a program to its next is marked `cross-site`, because the page has no origin, and would be refused (tried in Chromium). Other websites are kept out by `frame-ancestors` and by the ticket.

**Not tested:** a real iPhone or Mac, TLS, Mission Control's real page, heqk.

*This corrects the Conductor's first proposal on #1815, which said only "under its own path".* A public website without sign-in is **not** covered by `Web`; the page server
gets its visitors from a host in the kernel, which is the kernel session's.

### D4. The owner says yes to rights, not to a file

- Before an install Mission Control shows the rights as sentences, with the amounts. Without the owner's yes nothing is loaded.
- An update with the same or fewer rights needs no new yes. **One that wants more waits, and the old version goes on.** A shorter time between two calls of the clock counts as more.
- Taking a program away deletes its data, after a question that says so.

### D5. What a program cannot take from the device

- One call has a fixed budget in the manifest, below a ceiling of the kernel. Over it, the call is stopped.
- After repeated faults the program stays off, and the owner sees it. That is the supervisor's existing ladder.
- Memory, storage and the number of programs have fixed limits for all programs together.
- **Where it runs is open:** on core 0 in bounded calls, as every isolated program today, or on a worker core. The second needs an amendment to ADR 0060. Until it is decided, programs that are not HookProbe's do not run.

### D6. Data packages

A program's data is a package of its own: signed, read-only, with a tag of its own, and its own number against going back to an old one. The first is the
website's (`HQSITE1`). It needs a slot of its own kind, since a slot of the store holds 1 MiB and the website about 8 MB. **No general format is
made before there is a second kind of data.**

### D7. Who may sign

Unchanged: HookProbe only (ADR 0074, decision 1). Programs signed by an owner or by other makers need their own record with a threat model. This record is written so
that it can hold for them, and it does not allow them.

## A1. The right `Line`: one connection to one address (2027-01-02)

**Status:** the operator has decided that a program may have one connection to the outside, to the address that the owner enters, and to no other. How, below, is
the software factory's proposal with the kernel session's rules. **Built as a library (2027-01-02):** the right in the manifest, what kernel and program write to each other, when
the connection opens and ends, the questions and the time limits (`hal/src/appline.rs`, `appwire.rs`), with a program that lies and another side that fails in the tests. **Not built:** the network connection
itself, the owner's page for address and password, rules 7 and 8. **No kernel gives the right yet.** The number is taken here so that nobody takes it twice: **right 7,
commands 7 and 8.** (`Pages`, handing pages to a website, is right 8: A2 below.)

**What for:** the sign-in of ADR 0092 on a cloud machine keeps its list of changes in an external database. The program that speaks to the database gets this right.
It is an ordinary signed program, so it has its own memory, its own budget and no key of the sign-in.

| | |
|---|---|
| Amount | 1. It needs `Io` |
| Who opens it | The kernel, to the address in the owner's setting. The program never names an address and is not told one |
| `CMD_LINE` (7) | What happened: opened, bytes came, so many of yours were taken, closed. With it the time, and at each opening 32 fresh random bytes. The answer: bytes to send |
| `CMD_ASK` (8) | One question from the kernel, such as "keep this change". Its answer comes with a later call |

**Rules**

1. **The address** is a number. A name would begin a connection to a name server that nobody has declared (K-NIR's review, ADR 0089 A8.2). Never the machine itself, a loopback or a link-local address: a cloud provider's
   address for machine data is one of those.
2. One connection at a time, and a growing pause after a failure.
3. **It opens only with a known time and good random numbers.** Without the time no certificate can be checked. There is no way around either.
4. **A password** comes from the sealed settings with the message "opened". It never goes to a web page or into a log line. A new one overwrites the former one in both copies on the disk, and whoever changes one thing
   enters everything again (`hal/src/lineset.rs`, built and not used yet).
5. **The sign-in waits across many calls, so the wait has an end:** a fixed number of questions, a time limit, and "no" when it runs out.
6. **What the program says is not believed.** The sign-in checks each change itself (ADR 0092 D9). A program that answers for another customer, with an old answer or
   to another question is part of the tests.
7. **Taking the program away** ends sign-in with accounts, closed and not open. The owner's own key goes on working.
8. The watch over the machine's own connections is told about this one, so that it reports every other.

**What is missing before a program can run on a cloud machine** *(kernel session, 2027-01-02)*: nothing starts programs there, they have no place on its data disk, and the
limits for one call are the emulator's (2 s). The limits have to be measured on such a machine first, with the longest step of a TLS handshake: 6.8 million instructions in one call, and 22,752 bytes of stack,
measured on an emulated Cortex-A76. Nothing of `apps` has
run on a real cloud machine yet.

**Gates:** the program cannot reach another address; the line opens without time or random numbers in no case; each rule above has a test; the CM5's image is the same, byte for byte.

## The format

136 bytes at offset 72 of the manifest, described and built in `os/conductor/app-rights`: `read` for the kernel, `write` for the signer, `more_than` for D4.
`no_std`, no allocation, no unsafe code, no dependency. One set of rights has exactly one form.

**Nine kinds, eight places (2027-01-02).** The format knows nine kinds since A2 and A3, and one package has room for eight. No package needs all nine:
`Web` and `Service` are never in one package. The signer is refused a set that does not fit (`TooMany`, `Both`), and the kernel refuses the same bytes. No right
is ever left out without a word. The format itself did not change: a kernel from before refuses a package with right 8 or 9 as an unknown kind.

## Threats

| Attack | Answer |
|---|---|
| Program is hostile or taken over through its input | It has its own memory, its own data and its rights. No key, no device, no network |
| Its page attacks the signed-in owner | D3 |
| Its page imitates Mission Control to get the owner key | The frame and the name outside it (D3.6). **What stays:** Mission Control itself asks for the owner key before some changes, so a person can be fooled by a copy of that question inside the frame. Mission Control should close the frame before it asks |
| Update quietly takes more | D4 |
| Old, faulty version is brought back | The rollback number for each name, as in ADR 0074 |
| Two programs work together | They share no memory and no storage. **What stays:** hidden signals through timing |
| It fills the disk or uses all processor time | Limits for each and for all together (D5) |

## Gates

| Gate | Passes when |
|---|---|
| Format | Hand-written bytes, every bit changed once, every zero byte checked, fuzzing. **Done on the host** |
| Each right missing | A program without it gets a refusal and no byte |
| Neighbour | Two programs with the same rights: neither reads the other's memory, data or package |
| Browser | A hostile page tries to read Mission Control, send a write, set a cookie and open itself directly: nothing works. It can call its own program with its ticket, and not with that of another. In real browsers, on heqk. **Done against stand-in servers only (D3)** |
| Hang and flood | A program that loops or faults on every call: network, Wi-Fi and detection within their budgets |
| Update | More rights wait for the owner; fewer do not |

## Decided by the operator, 2026-12-29: accepted

1. **The five rights and D1 to D6 as a whole.**
2. **D3:** a program's page is a stranger to Mission Control, even where a closer tie would be more comfortable.
3. **D4:** an update that wants more waits for the owner, also when it repairs a fault.

## A2. The right `Pages`: handing pages to the website (decided 2027-01-02)

**Status:** ✅ **Decided by the operator, 2 January 2027,** as the software factory reports, which asked. Proposed by the Conductor on 2026-12-30; the way itself was proposed by the software factory, and the kernel session agreed with three conditions (both on #1815, 2026-12-30). **Built (2027-01-02):** the right in the manifest (number 8), the signer's name for it (`pages=1`), and its yes in the table of installed programs. **Not built:** everything the kernel does for it. **No kernel gives the right yet,** so a package that has it is refused as "not yet".

**One thing is simpler than the proposal** *(software factory, 2027-01-02)*: the right is a yes or a no, with the amount 1, like `Line`. The limit of 2 MiB is the kernel's and the same for every program. The sentence that the owner reads has no amount in it, and the table of installed programs has no place for one more number.

**What for.** The website's pages are one package, signed on another computer. A program should be able to add pages, such as a new article, without a new signature.

| Right | Amount | What the kernel checks |
|---|---|---|
| `Pages` | 1 (a yes) | Keeps a second, small page package that this program hands over, beside the signed one. 2 MiB at most, for every program |

- **The signed package lists what the second may bring,** each path with its content type. Anything else in it refuses the whole second package.
- **Pages only:** no redirect and no header lines.
- **Sealed, not signed:** the kernel adds a check value with a key of the device, bound to the generation of the signed package, and checks the second one again at each start. If it does not hold, the signed one answers alone.
- **All or nothing** after a power cut. A new signed package empties the place.

**Why a right of its own and not a part of `Web`:** `Web` answers people who are signed in. This changes what strangers see, and the owner should read that as its own sentence: *"May publish pages on your website, only at the addresses that the website allows."*

**What stays:** a program that is taken over can write what it likes on those pages. On a cloud machine the device's secret lies on the same disk (ADR 0097), so there the seal finds damage, not somebody who has the disk; and an older second package made under the same signed one can be put back.

## A3. The right `Service`: serving people who have an account (decided 2027-01-02)

**Status:** ✅ **Decided by the operator, 2 January 2027,** as the software factory reports, which proposed it and asked. **Built (2027-01-02):** the right in the manifest (number 9), the signer's name for it (`service=` with the KiB), and its place in the table of installed programs. **Not built:** everything the kernel does for it, which is the software factory's to describe here when it is. **No kernel gives the right yet.**

The sentence that the owner reads: *"Serves the people who have an account on this machine, and receives what their devices report."*

| Right | Amount | What the format and the table hold |
|---|---|---|
| `Service` | 1 to 1,024 KiB an answer. It needs `Io` | The largest answer, as with `Web` |

- **Never together with `Web`.** `Web` answers the machine's owner inside Mission Control (D3); `Service` answers people with an account. A package with both is refused, by the signer and by the kernel.
- **Why a right of its own:** it is another group of people, and the owner should read that as a sentence of its own.
- **The table of installed programs** has six numbers for each program, and they were taken. `Web` and `Service` share the third, "the largest answer", and one bit says which of the two it is. `Pages` and `Line` are one bit each.
- **A change from one to the other asks the owner** (D4), in either direction and also when the number gets smaller. What the owner agreed to is then the new one alone, because the table holds one of the two. So, unlike with other rights, **the version before does not come back by itself** when the new one fails: the program is off until the owner decides.

## Rights by number

| Number | Right | Since |
|---|---|---|
| 1 to 5 | `Io`, `Front`, `Web`, `Store`, `Timer` | D2, 2026-12-29 |
| 6 | `Memory` | 2026-12-30 |
| 7 | `Line` | A1, 2027-01-02 |
| 8 | `Pages` | A2, 2027-01-02 |
| 9 | `Service` | A3, 2027-01-02 |
