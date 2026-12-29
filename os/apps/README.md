<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# os/apps

The libraries of the apps that run on heqk, one Cargo workspace with stable Rust. **No image links one of them yet, and
none of them is an app yet:** an app is a small program around a library, and heqk's interface for apps is not finished.

| Crate | What it does | State |
|---|---|---|
| [`truth`](truth/README.md) | May this text go online? | Library with tests |
| `truth-tool` | For the build host: writes the list of approved sentences, checks many texts | Never on a device |

## Rules for a library in here

- `#![no_std]` with `extern crate alloc`, `#![forbid(unsafe_code)]`, no panic.
- No clock, no network, no files: time, random numbers and storage come in from the caller.
- Few dependencies, none with copyleft. An input is at most 32,736 bytes and a program at most 1 MiB.
- Only made-up texts in the tests.

```
cd os/apps && cargo test --release
python3 -I tools/ci/heqk_target.py os/apps     # do they build for heqk's processor?
```

A new crate needs its name in `members`; the checks find the rest.
