<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# A lost owner key: a way to a new one

**Status:** Choice B is built as proposed below and waits for the operator: merging it is the yes. Not used by any account, and an
independent look comes before the first one. Belongs to [ADR 0092](../adr/0092-identity-and-access-on-heqk.md), D5.

## The problem

A customer's owner key is the way back in when all passkeys are gone. We never have it, so we cannot make a new one. Replacing it with the
old key at hand is a change of its own (`Op::NewOwner`, #3363). This page is about the case in which the old key is **lost**.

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

1. **Ask.** A permanent admin makes a new owner key and touches their passkey. With two or more permanent admins it takes two of them. The new
   key itself signs only at the end, so the page has to read its file back before it asks.
2. **Wait 30 days.** Everybody in the account sees at the top of every page who asked, when, and the day it counts. It raises an alert at
   the start and at the end.
3. **Stop it.** Any permanent admin can, with one touch. So can the old owner key, and **any change it signs stops it**: it is not lost. While
   an admin is about to stop it, nobody else's change goes first. It also ends when whoever asked removes a passkey of their own, because they may have found
   a strange one.
4. **Finish.** After the 30 days the new key signs once more and an admin touches again. If nobody does that within 14 days, it is void.

Two more rules close ways around it:

- **It cannot begin within 30 days after somebody took anything from an admin:** removed or recovered them, or took their role or one of their
  passkeys. Otherwise one admin removes the others first, then asks alone.
- **The same ends a request that is waiting.** Otherwise whoever asked silences the one who could stop it.

## What it does not solve

- **The notice reaches only people who sign in.** heqk sends no e-mail. An owner who stays away for more than 30 days does not see it.
- A thief can add a passkey of their own and remove the owner's. The owner then cannot sign in, which they notice, and needs the old owner key.
- The waiting time is as good as the clock. ADR 0092 already asks for a second source for it. A clock that is wrong by 30 days would cut it short.
- After 180 days without a change nobody but the owner key can begin it. The page has to ask for the review of roles in time, every 90 days.

## Without any of this, today

- Say it when an account is opened: keep the owner key in two places.
- Ask now and then, while the person is in, whether they still have it. If they have, and only one copy, that is the moment for a second one.
- Suggest a second passkey on another device.

## What is built

`Op::AskOwner` and `Op::KeepOwner`, and `Op::NewOwner` by an admin, in `os/kernel/idlog`; the events and `Host::owner_asked` for the notice in
`os/kernel/idhost`; the owner's tool signs both the stop and the end. Tested: each step a second too early and too late, a stop on the last
day in every way, both ways around it from above, waiting until the other admin has to confirm the list, silencing the other admin during the wait, and a restart during the wait.

Still to do: the notice and the pages, and an independent look before the first real account.
