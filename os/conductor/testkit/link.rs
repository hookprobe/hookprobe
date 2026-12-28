// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! What the link-layer checks need at both ends: bytes that say where they came from, and the parts an end
//! has accepted. Shared by the mutation test of `hsp-link` and the fuzz targets `link_node` and
//! `link_device`. Included with `#[path]`; nothing ships from it.
#![allow(dead_code)]

/// A pattern that says which exchange and which place a byte came from.
pub fn pattern(exchange: u32, len: usize, salt: u8) -> Vec<u8> {
    (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(exchange as u8).wrapping_add(salt)).collect()
}

/// The parts an end has accepted for the exchange under way, by index: every version of each.
#[derive(Default)]
pub struct Parts(Vec<Vec<Vec<u8>>>);

impl Parts {
    pub fn clear(&mut self) {
        self.0.clear();
    }

    pub fn note(&mut self, index: u8, bytes: &[u8]) {
        let i = usize::from(index);
        if self.0.len() <= i {
            self.0.resize(i + 1, vec![]);
        }
        self.0[i].push(bytes.to_vec());
    }

    /// Whether `whole` is one accepted version of part 0, then one of part 1, and so on, with nothing over.
    pub fn made(&self, whole: &[u8]) -> bool {
        let mut at = 0;
        for versions in &self.0 {
            let Some(v) = versions.iter().find(|v| whole.get(at..at + v.len()) == Some(&v[..])) else { return false };
            at += v.len();
            if at == whole.len() {
                return true;
            }
        }
        false
    }
}
