<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ask

Ask a language model and read its answer. The crate has no network and no key: it makes the bytes of a request and reads
the bytes of a reply. Whether the text may go online is decided by [`truth`](../truth/README.md), not here.

```rust
let mut failed = Vec::new();
while let Some(model) = next(&MODELS, &failed) {
    let (status, body) = send(request(model, prompt, limits)?);      // the caller's: HTTPS, and the key into `key_header`
    match answer(model, status, &body) {
        Ok(a) => return Some(a),                                     // the text, and which model wrote it
        Err(why) => failed.push((model, why)),
    }
}
```

- **A fixed list of models.** `MODELS` says whom we ask and in which order. Nothing looks for others.
- **Half an answer is none.** One that was cut off, filtered or is empty is a failure with its reason.
- **Only the answer.** What a service sends as thinking is never read, and a text that begins like a plan is refused.
- **`LAST_RULE`** stands behind every prompt. It asks the model; it guarantees nothing.
- **`object`** takes the first whole JSON object out of an answer, also behind other words or in a code fence.

## What it cannot do

- Know what is in a prompt. **Nothing from a customer's or our own network belongs in one**, no address, no event, no message.
  The caller has to see to that.
- Tell whether an answer is true, or a plan that does not begin like one.
- Send anything on heqk: an installed program has no right to connect to the outside yet (ADR 0095, D2).
