# Coverage-guided fuzzing of the Conductor's protocol crates

libFuzzer targets for what `htp-wire`, `hsp-wire`, `hsp-link`, `hsp-core` and `hsp-client` read from a sender
they do not trust. This crate is a workspace of its own: nothing in `os/conductor` builds it or depends on it,
and nothing ships from it.

| Target | Who sends | What must hold, beyond not panicking |
|---|---|---|
| `htp_control` | the other end of a session | one encoding |
| `htp_pair` | anyone on the local network, before anything is authenticated | one encoding; a key request is answered only at its exact size; keys are taken only if the invite names them |
| `htp_inner` | the other end of a session | one encoding; an IP packet has the length its header states |
| `htp_renew` | whoever brings a renewed Shield list: the control plane or a stick | one encoding; a day exists; a part lies inside its file; a fetch goes on only from where it stands |
| `hsp_cbor` | the sender of any HSP or control message | the reader and the validator agree; one encoding; the limits hold |
| `link_node`, `link_device` | the other end of a session | a whole message is made of the parts taken for it and given once; sending ends |
| `hsp_index` | a program that can write the device's files | an index that is read is sound and this node's |
| `hsp_command` | a paired device, up to 48 commands in a row on a real volume | every answer is in the profile; another device's namespace does not change; a scrub finds nothing lost; an honest upload is still taken |
| `app_rights` | whoever brings a program | one encoding; every amount inside its limits |
| `hsde_intake` | a program that brings events | each number of a source is kept or counted as lost, once, also when saves fail; what a device brought above its share is named once |
| `hsde_log` | a damaged disk | it is refused, or every page is read whole; a save after it can be read |
| `hsde_message` | a program that asks, and for the answer the service | one encoding, both ways; no piece is empty before the last row |
| `hsde_query` | the one who asks, and a damaged disk | a reason, or an answer whose rows add up and lie in the time asked for; the same answer when the older pages are sealed first |
| `hsde_catalogue` | a damaged disk (the tag is checked first) | it is refused, or every row holds together and it can go on; a chapter's bytes give segments and notes, or an error |
| `hsde_round` | a damaged disk (the tag is checked first), when somebody is taken out | it is refused, or the new chapter opens, has nobody who went and every event of the others; doing it again changes nothing |
| `hsde_segment` | a damaged disk (the segment is authenticated first) | an error, or events that are events; an undamaged one gives back what went in |
| `hsde_pack` | a damaged disk (the block is authenticated first) | no panic; what is unpacked comes back after packing |

Not covered here: sealed records and signed key records, where a fuzzer cannot make a right tag or signature
(`hsp-link/tests/mutate_session.rs`, `hsp-client/tests/keys_mutate.rs`); the handshake
(`hsp-link/tests/mutate_open.rs`); a forged disk (`hsp-core/tests/forged.rs`). The kernel's parsers have
their own targets in `tools/fuzz`.

## Run

Needs a nightly toolchain and `cargo install cargo-fuzz --locked`. From `os/conductor`, write the seeds once
(the corpora of the mutation tests), then run a target from `os/conductor/fuzz`:

```
HEQK_MUTATE_SEEDS=/tmp/seeds cargo test -p htp-wire -p hsp-wire -p hsp-link -p hsp-core -p hsp-client --test mutate --test index_mutate
cargo +nightly fuzz run --fuzz-dir . -s none htp_control corpus/htp_control /tmp/seeds/48545001 -- -max_total_time=300
```

Each target's first lines name its seed folders. Start with seeds: from nothing, a run spends its time on the
first check of a parser. `-s none` leaves the address sanitizer out: the fuzzed crates forbid `unsafe`, and
`hsp_command` runs about 1.4 times as fast without it.

## The mutator, and what a clean run is worth

`src/cbor_mutator.rs` changes the items of a CBOR message and writes it back well formed, and in an input of
several messages it also drops, repeats and moves whole messages and puts a value from one command into the
next. `htp_control`, `hsp_cbor`, `hsp_command`, `link_node` and `link_device` use it beside libFuzzer's own
changes. It is there because a clean run without it said less than it seemed to: with a known fault put back
in a copy (a `CONFIG` without its full-tunnel key was read as a full tunnel), libFuzzer's own changes did not
find it in 29 million runs, and this mutator found it in fewer than 3,000, from an empty corpus.

So each target was given a fault made on purpose, in a throwaway copy, and one minute to find it (2026-12-28):

| Target | The fault | Found |
|---|---|---|
| `htp_control` | the full-tunnel key may be missing | 2,735 runs |
| `htp_pair` | a name may hold a control character | under 5,000 runs |
| `htp_inner` | an IPv4 packet may state less than its length | under 1,000 runs |
| `htp_renew` (2026-12-29) | a part may be of any length | under 300 runs, from the seeds |
| `hsp_cbor` | a key may come twice | under 100 runs |
| `hsp_index` | an object may come twice | under 11,000 runs |
| `link_node`, `link_device` | the length is taken from the part that came last, not from the last part | under 17,000 runs |
| `hsp_command` | the right to delete is checked in namespace 1, whatever the command names | 8,915 runs, 48 seconds |

Before the sequence changes, `link_device` and `hsp_command` did not find theirs. One fault each shows that a
target can see that kind of mistake, not that it sees every kind. `hsp_command` is the weak one: about 200 runs
a second, because each prepares a volume, against 100,000 and more for most others. Give it the longest runs.

A new target should first be shown to find a fault made on purpose.
