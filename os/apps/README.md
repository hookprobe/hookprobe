<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# os/apps

The libraries of the apps that run on heqk, one Cargo workspace with stable Rust. **No image links one of them yet, and
none of them is an app yet:** an app is a small program around a library. What such a program may do is decided
([ADR 0095](../../docs/adr/0095-rights-of-installed-programs.md)); the kernel does not enforce or give it yet.

| Crate | What it does | State |
|---|---|---|
| [`truth`](truth/README.md) | May this text go online? | Library with tests |
| [`ask`](ask/README.md) | Ask a language model and read its answer | Library with tests |
| [`cvepost`](cvepost/README.md) | The post about a flaw that attackers already use | Library with tests |
| [`press`](press/README.md) | Articles: may it go online, when, its page, the lists, the feed and the maps | Library with tests |
| `truth-tool` | For the build host: writes the list of approved sentences, checks many texts | Never on a device |

## Rules for a library in here

- `#![no_std]` with `extern crate alloc`, `#![forbid(unsafe_code)]`, no panic.
- No clock, no network, no files: time, random numbers and storage come in from the caller.
- Few dependencies, none with copyleft.
- **Work in pieces that fit the rights of a program:** at most 64 KiB to exchange with the kernel (`Io`), an answer of up to
  1 MiB in several calls (`Web`), 16 MiB of its own data (`Store`), called every 10 seconds at the earliest (`Timer`). Each call
  has a budget. These are first values. **There is no right to connect to the outside**, so an app cannot ask a model yet.
- Only made-up texts in the tests.

```
cd os/apps && cargo test --release
python3 -I tools/ci/heqk_target.py os/apps     # do they build for heqk's processor?
```

A new crate needs its name in `members`; the checks find the rest.
