// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! ADR 0089 D3 / K-NIR KN-2 (bench feature `svcdeps`): the device's own DNS query to the upstream resolver, the
//! `dns.resolver` probe. Pure, `no_std`, allocation-free, like `wanntp`: the caller frames the query with
//! `wanntp::udp4` on the WAN and offers each inbound reply's UDP payload to `accept`.
//!
//! The question is the root zone's NS set (". IN NS"). Every recursive resolver answers it from its cache, and it names
//! no third party, so the probe tells nobody what the household browses. An answer is accepted only when it echoes our
//! id, is a response (QR), uses the standard opcode, says NOERROR, repeats our one question and carries at least one
//! answer record. Anything else is "the resolver did not answer", never a crash.

/// The query is a fixed 17 bytes: header 12 + root name 1 + type 2 + class 2.
pub const QUERY_LEN: usize = 17;
const TYPE_NS: u16 = 2;
const CLASS_IN: u16 = 1;

/// The probe query for transaction `id` (recursion desired).
pub fn query(id: u16) -> [u8; QUERY_LEN] {
    let mut q = [0u8; QUERY_LEN];
    q[0..2].copy_from_slice(&id.to_be_bytes());
    q[2] = 0x01; // RD
    q[5] = 1; // QDCOUNT = 1
    // q[12] = 0: the root name
    q[13..15].copy_from_slice(&TYPE_NS.to_be_bytes());
    q[15..17].copy_from_slice(&CLASS_IN.to_be_bytes());
    q
}

/// True when `dns` (a UDP payload) is the resolver's good answer to `query(id)`.
pub fn accept(dns: &[u8], id: u16) -> bool {
    if dns.len() < QUERY_LEN {
        return false;
    }
    let be = |i: usize| u16::from_be_bytes([dns[i], dns[i + 1]]);
    let qr = dns[2] & 0x80 != 0;
    let opcode = (dns[2] >> 3) & 0x0f;
    let rcode = dns[3] & 0x0f;
    be(0) == id && qr && opcode == 0 && rcode == 0 && be(4) == 1 && be(6) >= 1 && dns[12] == 0 && be(13) == TYPE_NS && be(15) == CLASS_IN
}

/// A good answer to `query(id)` (one NS record, a compressed pointer to the question name) for the self-tests.
#[cfg(not(feature = "cm5"))]
pub fn sample_answer(id: u16, out: &mut [u8; 64]) -> usize {
    out[..QUERY_LEN].copy_from_slice(&query(id));
    out[2] = 0x81; // QR + RD
    out[3] = 0x80; // RA, NOERROR
    out[7] = 1; // ANCOUNT = 1
    let rr: [u8; 13] = [0, 0, 2, 0, 1, 0, 0, 0x0e, 0x10, 0, 2, 0xc0, 0x0c];
    out[QUERY_LEN..QUERY_LEN + rr.len()].copy_from_slice(&rr);
    QUERY_LEN + rr.len()
}

/// [P-wandns]: the query's bytes, and the acceptance rule on a good answer and on every way an answer can be wrong.
#[cfg(not(feature = "cm5"))]
pub fn selftest() -> bool {
    let q = query(0xbeef);
    let shape = q == [0xbe, 0xef, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1];
    // a good answer: the question echoed, one NS record pointing at a.root-servers.net (compressed name)
    let mut good = [0u8; 64];
    let n = sample_answer(0xbeef, &mut good);
    let g = &good[..n];
    let ok = accept(g, 0xbeef);
    let mut refused = !accept(&q, 0xbeef) && !accept(g, 0xbeee) && !accept(&g[..QUERY_LEN - 1], 0xbeef) && !accept(&[], 0xbeef);
    for (at, v) in [(3usize, 0x83u8), (2, 0x89), (7, 0), (12, 1), (14, 1), (16, 3), (5, 2)] {
        let mut b = [0u8; 64];
        b[..g.len()].copy_from_slice(g);
        b[at] = v;
        refused &= !accept(&b[..g.len()], 0xbeef);
    }
    let pass = shape && ok && refused;
    arch_aarch64::_print(format_args!(
        " [P-wandns] {} — ADR 0089 D3 dns.resolver probe: the query is \". IN NS\", recursion desired, 17 bytes={} | a good answer is accepted={} | refused: our own query, another id, a short or empty payload, NXDOMAIN, another opcode, no answer record, another question name / type / class, two questions={}\n",
        if pass { "PASS" } else { "FAIL" }, shape, ok, refused
    ));
    pass
}
