// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Minimal SHA-256 (FIPS 180-4), no_std, shared by HBoot + kernel for boot
//! measurement. NIST-vector tested. Not constant-time — boot-measurement use.
//! payload measurement; replaced by a vetted crypto crate alongside the
//! ed25519 verification in HBoot v1.

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn compress(state: &mut [u32; 8], block: &[u8]) {
    let mut w = [0u32; 64];
    for (i, chunk) in block.chunks_exact(4).enumerate().take(16) {
        w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ (!e & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Incremental SHA-256 — same `compress`/`K` core as `digest()`, added for the
/// P15 KDF (HMAC needs to stream `ipad || key-derived || message` without
/// heap-concatenating a possibly-multi-KiB message). `digest()` is left exactly
/// as it was (NIST-vector tested); this shares its primitives.
pub struct Hasher {
    state: [u32; 8],
    buf: [u8; 64],
    buflen: usize,
    total: u64,
}

impl Hasher {
    pub fn new() -> Self {
        Hasher {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
                0x1f83d9ab, 0x5be0cd19,
            ],
            buf: [0u8; 64],
            buflen: 0,
            total: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.buflen > 0 {
            let need = 64 - self.buflen;
            let take = need.min(data.len());
            self.buf[self.buflen..self.buflen + take].copy_from_slice(&data[..take]);
            self.buflen += take;
            data = &data[take..];
            if self.buflen == 64 {
                let block = self.buf;
                compress(&mut self.state, &block);
                self.buflen = 0;
            }
            // CRITICAL (metal-found): if `data` was fully absorbed into the partial
            // buffer without completing a block, the buffered bytes must be KEPT.
            // Returning here prevents the `self.buflen = rem.len()` below from
            // resetting buflen to 0 and SILENTLY DROPPING this update's bytes — which
            // made HMAC ignore any message tail that fit in the free buffer space
            // (e.g. a <=32-byte ciphertext), breaking authentication (tamper went
            // undetected on metal because the 28-byte secret hit exactly this path).
            if data.is_empty() {
                return;
            }
        }
        let mut chunks = data.chunks_exact(64);
        for block in &mut chunks {
            compress(&mut self.state, block);
        }
        let rem = chunks.remainder();
        self.buf[..rem.len()].copy_from_slice(rem);
        self.buflen = rem.len();
    }

    pub fn finish(mut self) -> [u8; 32] {
        let bitlen = self.total.wrapping_mul(8);
        let mut tail = [0u8; 128];
        tail[..self.buflen].copy_from_slice(&self.buf[..self.buflen]);
        tail[self.buflen] = 0x80;
        let tail_len = if self.buflen < 56 { 64 } else { 128 };
        tail[tail_len - 8..tail_len].copy_from_slice(&bitlen.to_be_bytes());
        compress(&mut self.state, &tail[..64]);
        if tail_len == 128 {
            compress(&mut self.state, &tail[64..128]);
        }
        let mut out = [0u8; 32];
        for (i, s) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&s.to_be_bytes());
        }
        out
    }
}

/// Self-test: the incremental `Hasher` MUST agree with the one-shot `digest()` for
/// every message length and every chunking. A metal run found a bug where a message
/// tail absorbed into the partial buffer was silently dropped (breaking HMAC auth for
/// short ciphertexts); this guards the primitive DIRECTLY, across the block boundary
/// (56/64) and the ≤32 partial-tail case that the bug hit — so any regression fails
/// loudly regardless of caller. Returns true iff every case matches. no_std / no heap.
pub fn hasher_selftest() -> bool {
    // Deterministic message bytes.
    let mut msg = [0u8; 200];
    for (i, b) in msg.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(31).wrapping_add(7);
    }
    // Awkward chunk sizes, including ones that leave a small partial tail.
    let chunk_sizes = [1usize, 3, 7, 28, 31, 32, 33, 63, 64, 65, 96, 127];
    // Lengths spanning empty, sub-block, exact blocks, and the 56/64 padding edges.
    let lens = [0usize, 1, 27, 28, 31, 32, 55, 56, 63, 64, 65, 91, 96, 119, 128, 156, 200];
    for &len in lens.iter() {
        let one = digest(&msg[..len]);
        for &cs in chunk_sizes.iter() {
            let mut h = Hasher::new();
            let mut off = 0;
            while off < len {
                let n = cs.min(len - off);
                h.update(&msg[off..off + n]);
                off += n;
            }
            if h.finish() != one {
                return false;
            }
        }
    }
    true
}

impl Default for Hasher {
    fn default() -> Self {
        Self::new()
    }
}

pub fn digest(data: &[u8]) -> [u8; 32] {
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut chunks = data.chunks_exact(64);
    for block in &mut chunks {
        compress(&mut state, block);
    }
    // Final padded block(s).
    let rem = chunks.remainder();
    let bitlen = (data.len() as u64) * 8;
    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    let tail_len = if rem.len() < 56 { 64 } else { 128 };
    tail[tail_len - 8..tail_len].copy_from_slice(&bitlen.to_be_bytes());
    compress(&mut state, &tail[..64]);
    if tail_len == 128 {
        compress(&mut state, &tail[64..128]);
    }
    let mut out = [0u8; 32];
    for (i, s) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&s.to_be_bytes());
    }
    out
}
