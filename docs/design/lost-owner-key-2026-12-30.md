<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# A lost owner key: a way to a new one

**Status:** Proposed 2026-12-30. Nothing of it is built. The operator decides. Belongs to [ADR 0092](../adr/0092-identity-and-access-on-heqk.md), D5.

## The problem

A customer's owner key is the way back in when all passkeys are gone. We never have it, so we cannot make a new one. Replacing it with the
old key at hand is a change of its own (`Op::NewOwner`, proposed in #3363). This page is about the case in which the old key is **lost**.

Losing it does not lock anybody out at once: passkeys go on working. But from then on

- whoever loses their last passkey is out for good;
- after 180 days without any change in the account, only the owner key can make the next one (`QUIET_SECS`), so the account can only be looked at.

## What makes it hard

A way to a new owner key without the old one is also a way for a thief with an admin's passkey. Today such a thief can do much, but never
for good: the owner key takes the account back. With a new way they could keep it. So the way has to be slow and loud, and the real owner
has to be able to stop it.

## Two choices

| | A. Leave it as it is | B. A new key after 30 days of waiting |
|---|---|---|
| Owner key lost, a passkey still there | The account goes on until the last passkey is lost | A new owner key after 30 days |
| Both lost | Out for good | Out for good |
| A thief has an admin's passkey, the owner still has the owner key | The owner takes the account back, also after months | The owner takes it back if they notice within 30 days. **After that the thief may keep it** |
| What we have to build | Nothing | One more kind of change, and a notice on every page |

**Proposal: B, for accounts where any passkey does.** Among home users and small firms a lost file is far more likely than a thief who stays
unseen for a month. Accounts with "hardware keys only", and so every partner, keep A: others depend on them, and they have more than one person.

## How B would work

1. **Ask.** A permanent admin makes a new owner key. The new key signs, and the admin touches their passkey. With two or more permanent admins
   it takes two of them.
2. **Wait 30 days.** Everybody in the account sees at the top of every page who asked, when, and the day it counts. It raises an alert at
   the start and again at every sign-in of an admin.
3. **Stop it.** Any permanent admin can, with one touch. So can the old owner key, and **any use of the old owner key stops it**: it is not lost.
4. **Finish.** After the 30 days the new key signs once more and an admin touches again. If nobody does that within 14 days, it is void.

Two more rules close ways around it:

- **It cannot begin within 30 days after an admin was removed or recovered.** Otherwise one admin removes the others first, then asks alone.
- **It ends when the admin who asked is removed or recovered,** or loses the role.

## What it does not solve

- **The notice reaches only people who sign in.** heqk sends no e-mail. An owner who stays away for more than 30 days does not see it.
- A thief can add a passkey of their own and remove the owner's. The owner then cannot sign in, which they notice, and needs the old owner key.
- The waiting time is as good as the clock. ADR 0092 already asks for a second source for it. A clock that is wrong by 30 days would cut it short.
- After 180 days without a change nobody but the owner key can begin it. The page has to ask for the review of roles in time, every 90 days.

## Without any of this, today

- Say it when an account is opened: keep the owner key in two places.
- Ask now and then, while the person is in, whether they still have it. If they have, and only one copy, that is the moment for a second one.
- Suggest a second passkey on another device.

## If the operator says yes

Two kinds of change (ask, stop) and one more proof for `Op::NewOwner`, in `os/kernel/idlog`; the notice as an event in `os/kernel/idhost`.
Tests before it is used: each step a second too early and too late, a stop on the last day, a power cut during the wait, both ways around it
from above, and a clock that jumps. An independent look before the first real account.
