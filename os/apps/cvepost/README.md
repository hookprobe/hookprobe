<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# cvepost

The post about a flaw that attackers already use. A model explains the flaw; every fact, date and link comes from CISA's
public list of exploited flaws, and our closing words from [`truth`](../truth/README.md).

```rust
let mut feed = Feed::new("2030-01-01")?;              // the first day that counts as recent
while let Some(bytes) = receive() { feed.push(bytes)?; }   // the list has 2 MB: it comes in pieces of any size
let recent = feed.end()?;                             // nothing is used of a list that is cut off
let Some(flaw) = choose(&recent.entries, |cve| has_a_post(cve)) else { return };
let post = finish(flaw, &ask_a_model(prompt(flaw, None)))?;   // or the reasons, for the next prompt
```

**`finish` refuses** an answer that names us or says "we"; that holds a version, a score or a CVE number that is not in the
facts; that tells the reader a patch can wait; that holds any markup but a few plain tags; that never speaks of the fix; or that
is shorter than 350 or longer than 1,100 words.

## What it cannot do

- **Tell whether the explanation is true.** A wrong sentence without a number in it passes.
- Notice an invented date or name.
- Know which flaws have a post: the caller has to look.
- Fetch the list or ask a model on heqk: an installed program has no right to connect to the outside yet (ADR 0095, D2).
