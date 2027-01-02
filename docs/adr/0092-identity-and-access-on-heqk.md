<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0092 — Identity and access on heqk, and every component watched

**Status:** ✅ Accepted by the operator 2026-12-28 (proposed the same day), with the three answers at the end. What exists is under "State of the work". `os/kernel/**` belongs to the kernel session, which reviewed the outline the
same day; its corrections are in D1, D2 and D4.
**Direction given by the operator, 2026-12-28:** build identity and access management on heqk, in place of an external identity server;
check it against the best in class (Keycloak, privileged access, RBAC); keep every component under the watch of our own security features.
**Relates to:** [0008](0008-rbac-admin-operator.md) (roles), [0023](0023-enforcement-separation.md) (observe by default),
[0055](0055-owner-policy-journal.md) (owner journal), [0058](0058-owner-signed-runtime-config.md) and
[0059](0059-secure-configuration-management.md) (the owner signs), [0089](0089-evidence-graph-and-service-contracts.md) (one graph).

## Context: what heqk has today

| | State |
|---|---|
| Sign-in | One owner, one random key, stored only as a salted hash |
| Sessions | 128-bit id, `HttpOnly`, `SameSite=Strict`; form tokens against cross-site requests |
| Guessing | Limited per address and for all addresses together |
| Several users, roles, passkeys | No plan and no code (confirmed by the kernel session) |
| A refused sign-in | Counted for the limit only. **No event, no detection** |

The part that decides who gets in is the part we watch least.

## Decision

### D1. Three parts, so no single fault opens the door

| Part | Does | When it fails |
|---|---|---|
| `el0-iam`, a new isolated server | All of `os/kernel/idhost`: checks passkeys, keeps sessions and roles, takes changes | Accounts cannot sign in and are signed out. The kernel and the owner key's way in go on |
| Kernel | Network, clock, random numbers, the note and the record. Asks "who is this token?" on every request, and **keeps one line per session**: digest of the token, person, role, start | Nothing is served |
| Owner key | Always signs in on the device itself, without `el0-iam`, and alone signs network, Wi-Fi and policy files | The device must be claimed again |

It is not part of the HTTPS server: the code that reads bytes from strangers must not share memory with the code that checks identities.
**A signed-in user, admin included, can never replace the owner's signature.**

**Changed by the operator on 2026-12-29.** Before, `el0-iam` was only to check passkeys, and the kernel was to keep sessions and roles.
The code of step 3 does checking, sessions, roles and the order of writes in one place, so all of it runs in the isolated server:

- **Why the line:** a taken-over server could otherwise answer "that is the admin" to any token. The answer must fit the line: the same
  person, never a higher role than at sign-in. If it does not, the request is refused and that is an event. A taken-over server could still
  sign somebody in, as it could before this change, but not without leaving a record: the kernel writes the line only after the sign-in
  is on record.
- **After a crash** the server goes on with the bytes it kept after the last call that ended well, so that nobody gets fresh tries at
  guessing by crashing it. Two crashes in a row on the same bytes: it starts empty, and everybody signs in again.
- **Open:** how long a call with a signature check takes on the device. It runs on the core that also serves the Wi-Fi.

### D2. Two ways in

| Where | Sign-in |
|---|---|
| A standalone device, reached by address or local name | The owner key, as today. No account and no internet |
| A service with its own domain name | Passkeys. **No password is stored anywhere** |

Browsers do not accept a passkey for a bare address, so passkeys cannot replace the owner key at home. A synced passkey is enough for
normal work; it is not enough for the highest NIST level, which needs a key that cannot leave its hardware.

**All passkeys of our own service belong to one name: `hookprobe.com` (operator, 2026-12-31).** A passkey belongs to its name for good, so
this is fixed before the first account. With the name of the whole domain a passkey works at every address under it, and a page can
move. heqk still compares the exact address of the page: a touch from another address under that name is refused, and a foreign site
gets nothing from the browser. Both were tried in a browser. A service of somebody else uses its own name.

**The simplest way is the default (operator, 2026-12-30): any passkey does, also for an admin.** The page offers what the person's own
phone or computer has: face, finger, or the PIN of the computer. A phone is not needed. The price: whoever takes over the account that
copies an admin's passkeys between devices (Apple, Google, a password manager) can sign in as that admin.

**Hardware keys only** is one signed change for customers who want more, and for every partner, because others depend on them. It is
refused while an admin still has another kind of passkey. After it an admin has only hardware-bound keys, and nothing takes it back. The
chain does not know who is a partner: whoever makes one waits until this change is in that customer's chain.

**One touch less when somebody enrols.** The touch that approves the enrolment also signs the person in: once, in the same browser,
within two minutes, and only when the enrolment is written. The browser shows the signature of that touch once more, because another site of the
same domain could plant a cookie.

### D3. Roles from ADR 0008, read inside a tenant

viewer, analyst, responder, tenant-admin, admin. The default is no. Two additions:

- **Separated duties:** whoever asks for a higher role cannot approve it.
- **No role reaches another tenant,** except by an assignment written for that tenant.

### D4. Where things are kept

Users, passkeys and roles become new record types in the owner journal of ADR 0055. There is no second store. Sign-in events go to the
evidence graph, never to the journal. The journal holds about 500 entries, which suits one organisation and **not a public service with
many customers.** D9 says where their data is kept.

### D5. Higher rights only for a while

| Practice | Here |
|---|---|
| Higher role for a limited time | An analyst asks for responder, for at most 4 hours; it ends by itself |
| Second person | The admin role takes two admins, or the owner key: inviting an admin, making or lending one, recovering one, and recovering somebody who was one in the last 90 days. With one admin only the owner key can. Only somebody who has enrolled can become admin, and the second admin is shown who last invited or recovered that person. For the lower roles the one who asks and the admin who agrees are the two people |
| Check again before a dangerous action | A fresh passkey touch for users, roles, keys and blocking |
| Stop someone now | Ending a user ends all their sessions at once |
| Emergency access | The owner key, kept offline in two places, tested every 90 days. **Every use raises an alert** |
| Another owner key | One signed change, by the present owner key, the new one and a permanent admin's touch together. A device always begins with the customer's first owner key and finds in the chain which one counts now. If the present key is lost, an admin gets another one after 30 days in which every admin and the old key can stop it; not with "hardware keys only" ([how](../design/lost-owner-key-2026-12-30.md)). **Not covered:** a thief with an admin's passkey whom nobody notices for 30 days can keep the account that way; whoever has copied the owner key can first recover an admin with it, so replace it at once; and after a device has lost its note, an old copy of the database would bring the old key back |
| Review | Every 90 days an admin confirms the list of who can do what, with a touch. Giving a role confirms it as well. Unconfirmed roles end. An unconfirmed admin can still get in, but only to look and to confirm the list, so a customer who forgot is not locked out |
| Record of what was done | Every change: who, what, before, after |

### D6. Sessions

| | Normal | Admin |
|---|---|---|
| Ends after | 24 hours | 12 hours |
| Ends when idle | 1 hour | 15 minutes |

These are the values of NIST SP 800-63B-4 for its levels 2 and 3. Recovery codes work once, have at least 64 random bits, are stored as a
hash, and their use always notifies the user and the owner.

What a page asks by itself, such as news every minute, is no sign that somebody is there. The page says so of itself, and the server asks
heqk through `Host::by_itself`; otherwise a page left open keeps an admin in for the whole 12 hours.

### D7. Every component is watched, or it does not ship

Each component answers five questions in one table that the build reads. **An empty answer fails the build.**

| Column | Question |
|---|---|
| Alive | Which test proves that it does its work, not only that it answers? |
| Normal | Which numbers describe normal use? |
| Events | Which security events does it write? |
| Detection | Which rule reads them? |
| Failure | What happens when it stops: refuse, or let through? |

The first table covers sign-in, HTTPS, web server, network services, Wi-Fi, WPA keys, management shell, detection engine, storage, updates and
the supervisor itself.

### D8. What sign-in reports

| Event | Seen as an attack when | ATT&CK |
|---|---|---|
| Sign-in refused or slowed down | Many from one address, or a few each from many | T1110 Brute Force |
| Sign-in accepted | After many refusals, or at an unusual time or place | T1078 Valid Accounts |
| Session used | It appears from a second address or browser | T1539 Steal Web Session Cookie |
| Passkey added, recovery code used | Soon after refusals, or from a new address | T1098 Account Manipulation |
| User or role changed | Always shown to the owner | T1098 |
| Permission refused | One user is refused in many areas | T1078 |
| Sign-in settings changed, `el0-iam` restarted or answered wrongly | Always | T1556 Modify Authentication Process |

`os/kernel/idhost/src/watch.rs` does this, with its numbers at the top. Three things are not in it: unusual times of the day, which would
need weeks of a person's habits; a session at a second address alone, because phones change theirs all the time; and `el0-iam` itself, which the component watch covers. A made-up month of sixteen people raises nothing
in its tests; a real one has not been measured.

Events carry a user number, never a name, key or code. They observe; ADR 0023 decides about blocking. They count toward the security
score only after their false alarms are measured. User, session and sign-in are new kinds of node, so ADR 0089 needs an amendment first.

### D9. Where identity data is kept (added 2026-12-28)

**heqk decides, the store only keeps.** Whoever controls the store must not be able to let anybody in.

| Where | Main copy | Second copy |
|---|---|---|
| A standalone device | Its own owner journal (D4). No cloud, no account | None, unless the owner exports one |
| The cloud service | An external database on a private network, reached only through a connector | The database's own backups |
| A customer with a HookProbe device | *Proposed:* that device, with the cloud keeping a copy | The cloud's database |

What a breach of the database or the connector must not achieve, and what prevents it:

| Attack | Defence |
|---|---|
| Add a user, raise a role | **Every change is signed by the admin's passkey:** the challenge is the SHA-256 of the change, so one touch approves exactly that change. The signature is stored with it and checked at every load. The first admin of a tenant is signed by the owner key |
| Bring a removed user back with an old copy | Each tenant has a change number inside the signed data, and each change names the one before it. heqk refuses a number lower than the highest it has seen |
| Move a record to another customer | The tenant number is inside the signed data, and each tenant's records are encrypted under a key of its own |
| Read names and addresses | They are encrypted before they leave heqk. Only record numbers, tenant numbers, sizes and times are visible |
| Sign in with stolen data | Only the public half of a passkey is stored, and no password |
| Delete or withhold records | **Not prevented.** Nobody gets in who should not; people may be kept out until the backup is back. It raises an alert |

- **Deleting a customer** destroys their key, which makes every copy unreadable, backups included. *(2027-01-02:)* once there is a nightly copy for a lost data
  disk (ADR 0097 A3), it holds these keys too, so a deletion is final when the database's backups have expired.
- **Deleting one person.** The chain is never changed, so it holds numbers, roles and keys, and no names. Names and addresses are kept
  apart, one sealed record per person, which can be replaced and deleted. The database's backups keep a deleted name until they expire,
  so how long backups live is the longest time a deletion takes. The connector can delete a name and never a change. A thief of the
  database can bring an older name back; a name decides nothing.
- **The database is down:** heqk goes on with the verified copy in its memory. Nobody can be added or removed until it is back. After a
  restart without the database only the owner key signs in.
- **Records of who did what** are appended and never changed. They are to go to a second machine as well, so that an intruder on one
  cannot erase them. They hold numbers of people, network addresses and times, sealed like everything else, and no names; giving
  oneself a name and deleting one are on record too. What strangers can cause is collected for a minute, so they cannot fill the
  database, and strangers, each person and the acts of admins have places of their own, so nobody pushes out the others. The
  connector can neither change nor delete an entry, nor say when one came, nor leave a number out; the database itself deletes it
  after a year. The reader is told when entries are missing at the beginning, in the middle or at the end. A change is in force when
  the store has it, and is called done when it is on record as well; when the store does not keep entries for five minutes, that is an
  alert. **Not noticed:** an end without a change in it that is cut while the device is off. **Not built:** the second machine.
- **The connector** passes records along and holds no key that signs or decrypts them. *(Operator, 2027-01-02:)* it runs on heqk itself, as a
  signed program with one connection to the database and to nothing else (ADR 0095 A1), with no other machine in between. Until that is
  built, it is a program on another machine.

**Open before real users:**

- Where the encryption key comes from when a cloud machine starts, and who remembers the highest change number for it. The machine has no
  security chip (checked 2026-12-29: the provider offers none for this type, and none to a system image of our own).

| Choice | A stolen copy of the disk | The cloud provider | Restart with nobody there |
|---|---|---|---|
| On the machine's disk | Opens everything | Can read it | Works |
| The provider's key vault | Opens nothing by itself | Can read it, and so can whoever takes over our account there | Works, once heqk has a TLS client |
| **Proposed: a HookProbe device of the operator's hands it over** | Opens nothing without the operator's touch | Would have to read the running machine's memory | Waits for a touch. Until then only the owner key signs in |

  The device gives the key over heqk's own channel, to a machine key it knows, after a touch for each start, and keeps the highest change
  number as well, so both questions have one answer. A second device is the reserve. A request nobody expects is itself an alarm: somebody
  runs a copy of the machine. The price is that a restart at night waits for a person.

## State of the work, 2026-12-29

Host-side code with its tests. **No image contains it yet and nobody signs in with it.** The kernel side is steps 3 and 4 below. The parts
enter the component table of D7 with the image that contains them.

| Part | Where | Proof |
|---|---|---|
| The record of who did what on one device, without accounts or a database | `os/kernel/actlog` | The power cut in every write, also one that damages the blocks next to it: what was said to be written is there. A store that fails, is changed by somebody else or is full; an hour of guessing |
| Passkey check | `os/kernel/passkey` | The examples of the W3C standard, attacks, fuzzing |
| Signed changes of people, roles and keys; two people for the admin role; another owner key; any passkey, or only hardware keys for admins | `os/kernel/idlog` | Every role against every change; every changed bit of a stored chain is refused; fuzzing |
| Roles that end after 90 days unless an admin confirms them | `os/kernel/idlog` | Each role to the second, before and after; a clock years ahead does not make them last |
| Limits against people inside who block others: 5 passkeys each, 6 changes of one's own passkeys a day, 60 other changes of an admin, 2 open questions | `os/kernel/idlog`, `os/kernel/iam` | A person being removed cannot make the removal void by changing keys all the time, and an admin not by changing anything else, neither for the owner key nor for another admin |
| Signing in, sessions, approvals | `os/kernel/iam` | Late, repeated, swapped and copied answers are refused; the limits of D6 to the second |
| One customer's sign-in as a whole: sessions, the order of writes, the second admin, events, state for the component watch | `os/kernel/idhost` | The power cut at every step of a write, and again at every step of the restart: an approved change is always finished and always told; a store that is slow, silent, rolled back, changed by somebody else or refuses; fuzzing with the database in an attacker's hands |
| The attacks of D8 | `os/kernel/idhost/src/watch.rs` | Each one at its limit and just below it; a made-up ordinary month raises none |
| The sign-in server's commands: also the second admin, names, and the record in the store (2027-01-02) | `os/kernel/idsrv` | A day at a customer, byte for byte; every input cut at every length; a proposal shown whole, approved by the other admin only, or taken back; names and the record for admins only, also when an answer of the store comes late; missing, foreign and cut entries are named; every answer has a length that the kernel takes |
| What the sign-in page asks for, for one customer or many: opening an account, signing in, invitations, people, the owner key. No image contains it yet (2027-01-02) | `os/kernel/idweb` | With the real sign-in server behind it and passkeys in software: the whole life of an account, also when everything around it says "not now" at each place and when each request comes twice; two customers that are nothing to each other; a stranger who sends anything at all; a crowd from one network; a copy of the owner key alone |
| The note of each customer, for a machine with many of them (2027-01-02) | `os/kernel/hal/src/idnotes.rs` | The power cut at every write, also with half a write and with a disk that keeps only a part: the old note or the new one, and while a damaged note is being replaced: damaged or the new one. Every changed sector is "damaged", never the note before it in silence. A disk that does not read is not an empty disk |
| Records and names sealed with a key per customer | `os/kernel/idstore` | A record opens only in its place and with its key; the stored form agrees with a separate implementation |
| The record of who did what | `os/kernel/idhost/src/record.rs`, table `entries` | A power cut at every step, a store that is away, cut or written to by somebody else, an hour of guessing, also from ever new addresses (about one entry a minute); a store that hides entries from the reader; a person inside who makes noise; the daily deletion on a real MySQL; fuzzing. An independent review found nine faults, all closed |
| The connector to the database | Private repository since 2026-12-30: it belongs to the cloud service | Against a real MySQL. On the operator's database service: encrypted, and changing or deleting is denied |
| The owner's tool, which says in words what is being signed | `tools/owner-sign` | It reads the bytes with its own decoder and refuses what it does not fully understand, and an invitation whose key is not the one the invited person told the owner |
| All of it together | Private repository, with the connector | Chromium with passkeys, from the first invitation to a removed person and their deleted name, a dead connector, a restart, a lost admin and a store that lost a change |

**What the caller must do,** learned while building the proof. `os/kernel/idhost` does the points marked with ✓, so that nobody has to
build them a second time. What is left for its own caller is at the top of that crate.

- ✓ Keep the approved change itself, together with the last one (`Memory`), before it is written: outside the database, in the device's
  sealed store. Apply it only after the store has kept it. Until then nothing else is changed, and whoever loses access by it has none.
  Everybody else goes on.
- ✓ When the store does not answer, or the power goes, write the same bytes again until they are there, and never another change in
  their place. A slow database can still write the first one, and both in one chain do not fit. Say "not written yet", not "failed".
- ✓ Without the last change outside the database, a store that lost its newest one is not noticed. A missing or damaged note is an alarm,
  never a first start. A note that is older than the store is one too: somebody may have been removed since, so nobody gets in.
  When the note is gone for good, for example with the device, the owner key signs where the list ends. Only the owner can know whether
  the database is an old copy. The signature is good for that one start: a second loss needs a new one.
- ✓ Tie every answer to the request it belongs to. One that comes late or twice must not count for another.
- ✓ Keep only the hash of a session token, and look at the session again on every request.
- ✓ Show the second admin one proposal, and let them approve that one. It is not replaced by somebody else's while it waits.
- ✓ Let nobody in after a start before the store has given everything: the change that removed them may be the last one.
- ✓ Record a change before it counts as done, and raise an alert for every one by the owner key and every one that takes away an admin or
  the admin role, also by a recovery (`Event::alert`). One admin can still do that to all the others; it does not give them a second
  admin, but it leaves them alone.
- Give the clock only when a second source agrees with it. The first time after a start comes from the network and is not signed, so
  one forged answer could put the list of changes years ahead, and then only the owner key could go on. ✓ As a second line, a change
  more than 180 days after the one before it needs the owner key. That is twice the time of a review, so that an admin who is late
  can still confirm the list. Without a clock nobody is in, so the owner's own way to the device must not lead through here.
- ✓ Check one change in a call. A page of them could take longer than an isolated server is given.
- When a person has just made a passkey, the page asks for exactly that one. Otherwise the browser may offer an older one of theirs.
- Tell a stranger only "refused". The reason goes to the record.
- Whoever holds the secret half of an invitation's key becomes that person. **Two ways:** the invited person makes the key and gives only
  its public half, or the admin's browser makes it and the link carries it. The link is one message instead of three, and whoever opens
  it first is in. So a link works once, ends after seven days at most and for an admin after one, and goes to that person alone. An
  account with "hardware keys only" uses the first way for its admins.
- ✓ Every invitation and every recovery raises an alert, because a device that was left open is enough for one. An invitation ends when the
  admin who made it is removed, recovered or lowered, and when the owner key that made it is replaced.
- ✓ Offer the owner key alone only to let one person in again: the first one, and once they are gone the admin who joined first
  (`Host::way_back`). **Whoever leaves and has the owner key gives it back first:** change that key, then remove them. Without its present
  holder that takes 30 days, and they can stop it.
- Begin a change for the owner key only for somebody who is at the device or has proven that key, never on the word of an admin. While
  that question is open, nobody else changes anything for the customer: otherwise an admin who is to be removed could make the owner's
  signature void again and again. It can be withdrawn.
- MySQL alone waits for a lock long after the connector has gone, and then writes. The connector tells it to give up after three seconds.

**An independent review on 2026-12-29** of the code above, by reading, found no way for somebody who has the database, the connector or
the network to gain a role. It found that one admin could get a second admin account by taking a role, recovering the account and asking
for the role back; that a power cut could end all changes; that a viewer could hold up everybody else's changes; and that strangers could fill the
table of open questions. These are closed, each with a test that repeats the attack. The reviewer then attacked the repairs, found
variants of two of them (an admin instead of a viewer, somebody inside instead of a stranger) and a mistake in a third, and these are
closed as well. In `idhost` it then found that a stolen session passed for a fresh touch with the thief's own passkey, that a second admin
could be made to approve another proposal than the one on their screen, and that a removal could vanish without an alert when the power
went. The last one led to keeping the whole change in the device's note. A look at the repairs found that alarms could stay unsaid, that an
old note let removed people in, and that a sign-in at the wrong moment after a restart stopped all changes. All of these are closed with
a test each, and a test of random orders of work, late answers and power cuts now looks for the next one. It was an AI review inside the project. It does not
replace the outside review below.

## Checked against Keycloak

| Keycloak has | Here |
|---|---|
| Users, roles, organisations, sessions, admin events, brute-force protection, recovery codes, step-up, key rotation, limited admin rights | Yes, in D1 to D8 |
| Passwords, password rules, one-time codes from an app | No. Passkeys replace them |
| Groups, roles made of other roles | Not at first; five roles are easy to check |
| Sign-in for other programs (OpenID Connect), service accounts, consent | Later, when one of our own services needs it |
| SAML, LDAP, Kerberos, sign-in with other providers | No |
| An admin acting as another user | No, on purpose: it blurs who did what |

## Order, and the proof for each step

| Step | Proof |
|---|---|
| 1. Events and a detection for sign-ins with today's owner key | A guessing run on QEMU raises one detection; a week of normal use raises none |
| 2. The component table and its build check | Removing one answer turns the build red |
| 3. `el0-iam`, passkeys, one admin | Altered, replayed and foreign-site sign-ins are refused; with `el0-iam` stopped nobody new gets in and the owner key works |
| 4. Roles, tenants, limited-time rights | A test for every role and action, in both directions, and across tenants |
| 5. Move the users | Each person is invited and creates a passkey. Old passwords are not copied |

**Before step 3 on a cloud machine:** the connector and the key of D9, and a secret of its own per machine. Today every build except the CM5's uses a fixed test
key for HTTPS.

## Consequences

- We own a security-critical part. It needs a review by someone outside before it guards anything on the public internet.
- The present identity server runs until step 5. Nothing is switched off early.

## Not checked

- Whether the CM5 has room in its address window for one more isolated server. Measured 2026-12-29 for ARM: the sign-in parts
  together are about 111 KB of code, and 116 KB of memory for 64 people with 192 passkeys and 64 sign-ins under way. The server's own
  frame comes on top.
- The parts of Keycloak's guide on brute-force modes and events could not be read in full.
- NIST's limit on failed attempts was read only in summary.

## Decided by the operator, 2026-12-28

1. The direction is accepted.
2. Step 1 may add a detection for many refused sign-ins. It reports and blocks nothing.
3. Every admin gets a hardware security key (D2).
4. The cloud service keeps its identity data in an external database (D9).
5. Records of who did what are kept for one year. Confirmed 2026-12-29.

2026-12-29:

6. All of sign-in runs in the isolated server, and the kernel keeps one line per session (D1).
7. A factory reset erases the device's record of who did what: the device may go to somebody else. The record of a cloud customer is in
   the database, and no device's reset touches it.

2026-12-30:

8. The simplest way is the default: face, finger or the computer's PIN, by a passkey. In a personal account every person may use any
   passkey, an admin too. A partner needs hardware-bound keys, and any other customer can choose them (changes point 3).

## Sources

[NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html) ·
[Keycloak administration guide](https://www.keycloak.org/docs/latest/server_admin/index.html) ·
[Teleport access requests](https://goteleport.com/docs/identity-governance/access-requests/) ·
[Microsoft Entra emergency access](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access) ·
[Entra privileged identity management](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-configure) ·
[MITRE ATT&CK](https://attack.mitre.org/) · the 4-hour limit in D5 and its two-admin rule are our own choice.
