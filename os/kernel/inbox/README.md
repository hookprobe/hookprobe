# Messages from a form

A website that heqk serves can have a form. This crate checks what the form says, limits how much comes in, and keeps the messages closed so that
only the owner's key opens them (ADR 0097 A2).

| Part | What it does | Where it runs |
|---|---|---|
| `Said::read` | Reads the form strictly | In a process of its own that has nothing but this one form |
| `Said::take` | Checks the same things again | Kernel |
| `Inbox` | Limits, the store, the times, deleting | Kernel |
| `keys` | The key pair, closing and opening messages, changing the owner key | Kernel |

- A message is deleted 90 days after it was answered, and after one year at the latest. Nothing is deleted while the clock cannot be trusted.
- When the store is full, a new message is refused and the sender is told. Nothing is ever overwritten.
- Who loses the owner key loses the messages.

Tests: `cargo test --features keys`. They cut the power at every write and every flush, with any part of what was not flushed on the disk.
