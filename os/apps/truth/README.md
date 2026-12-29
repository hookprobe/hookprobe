<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# truth

May this text go online? A list of forbidden words is never complete, so the rule is the other way round: **a sentence
that speaks of HookProbe passes only when somebody approved it.**

```rust
let approved = Approved::read(&file)?;             // no list, no answer: there is no empty one
let text = Text { address, title, content, ..Text::default() };
let may_go = findings(&text, &approved)?.is_empty() && last_look(&text)?.is_empty();
```

- **`findings`** names each sentence that speaks of us and that is not on the list. It reads the title, the summaries, the
  text, the words behind pictures and the structured data.
- **`last_look`** refuses what no text may say, approved or not: that a patch can wait, that HookProbe is open source, that
  we protect against a flaw. A post about a flaw may name us only in `CLOSING`.
- **An error is a no.** An entity the crate does not know, a control character or broken structured data is `Unreadable`.

The list comes from the approved claims of `brand/` at one commit, the descriptions in `brand/rules.json` and a file of
plain sentences. `truth-tool list` writes it on the build host.

## What it reads as a reader does

A `<` that begins no tag is a character: in `if (rc < 0) { // ...` the comment is text. `alt` and `title` count with any
quotes. Characters that nobody sees are left out, and the hyphen that does not break is a hyphen.

## What it cannot see

- A claim that names nobody: "the attack was stopped in 10 microseconds".
- A name cut by a tag (`NA<b>PSE</b>`) or written with letters of another alphabet that look the same.
- Whether an approved sentence is still true, or stands where it misleads.
- A price or a comparison in a sentence that names nobody.
