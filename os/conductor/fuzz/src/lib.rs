// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What the fuzz targets share.

pub mod cbor_mutator;

/// The messages of an input that carries several: each has its length before it, two bytes, big-endian (the
/// form `testkit/mutate.rs` writes its `-seq` seeds in). What does not fit that form ends the list. At most
/// `most` messages are given, so one input is a bounded amount of work.
pub fn sequence(mut data: &[u8], most: usize) -> Vec<&[u8]> {
    let mut out = vec![];
    while out.len() < most {
        let Some((len, rest)) = data.split_first_chunk::<2>() else { break };
        let len = usize::from(u16::from_be_bytes(*len));
        let Some(message) = rest.get(..len) else { break };
        out.push(message);
        data = &rest[len..];
    }
    out
}

/// What `f` wrote into a buffer of 4096 bytes.
pub fn encoded(f: impl FnOnce(&mut [u8]) -> usize) -> Vec<u8> {
    let mut b = vec![0u8; 4096];
    let n = f(&mut b);
    b.truncate(n);
    b
}
