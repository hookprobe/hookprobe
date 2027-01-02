// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! A store in memory, with a cache like a real disk's.

use inbox::{Store, BLOCK};

/// Each write and each flush is one step. The power goes at step `cut`: of what was written since the last flush, `lands` says which blocks
/// have reached the disk. One is torn, blocks around it are hurt too, and nothing works any more.
#[derive(Clone)]
pub struct Disk {
    pub data: Vec<[u8; BLOCK]>,
    pub apart: u32,
    pub steps: usize,
    pub cut: usize,
    pub lands: Lands,
    /// These steps are refused, and nothing happens.
    pub refuse: fn(usize) -> bool,
    pub unreadable: bool,
    pub cache: Vec<(u32, [u8; BLOCK])>,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Lands {
    Nothing,
    All,
    Odd,
    Even,
    OnlyTheLast,
}
pub const LANDS: [Lands; 5] = [Lands::Nothing, Lands::All, Lands::Odd, Lands::Even, Lands::OnlyTheLast];

impl Disk {
    pub fn new(blocks: u32, apart: u32) -> Self {
        let data = vec![[0; BLOCK]; blocks as usize];
        Disk { data, apart, steps: 0, cut: usize::MAX, lands: Lands::All, refuse: |_| false, unreadable: false, cache: vec![] }
    }

    /// The power is back.
    pub fn again(mut self) -> Self {
        self.cache.clear();
        Disk { steps: 0, cut: usize::MAX, ..self }
    }

    fn step(&mut self) -> bool {
        self.steps += 1;
        if self.steps == self.cut {
            let cache = std::mem::take(&mut self.cache);
            let last = cache.len().saturating_sub(1);
            let landed: Vec<_> = cache.into_iter().enumerate().filter(|(n, _)| match self.lands {
                Lands::Nothing => false,
                Lands::All => true,
                Lands::Odd => n % 2 == 1,
                Lands::Even => n % 2 == 0,
                Lands::OnlyTheLast => *n == last,
            }).collect();
            for (_, (at, data)) in &landed {
                self.data[*at as usize] = *data;
            }
            if let Some((_, (at, data))) = landed.last() {
                let (at, apart) = (*at as usize, self.apart as usize);
                for hurt in at.saturating_sub(apart - 1)..(at + apart).min(self.data.len()) {
                    self.data[hurt][100..].fill(0x5a);
                }
                self.data[at][..256].copy_from_slice(&data[..256]);
            }
        }
        self.steps < self.cut && !(self.refuse)(self.steps)
    }
}

impl Store for Disk {
    fn blocks(&self) -> u32 {
        self.data.len() as u32
    }
    fn read(&mut self, block: u32, out: &mut [u8]) -> bool {
        for (at, out) in (block..).zip(out.chunks_mut(BLOCK)) {
            let cached = self.cache.iter().rev().find(|(n, _)| *n == at).map(|(_, d)| *d);
            out.copy_from_slice(&cached.unwrap_or(self.data[at as usize]));
        }
        !self.unreadable
    }
    fn write(&mut self, block: u32, data: &[u8]) -> bool {
        assert!(data.len().is_multiple_of(BLOCK) && block as usize + data.len() / BLOCK <= self.data.len());
        self.cache.extend((block..).zip(data.as_chunks::<BLOCK>().0.iter().copied()));
        let ok = self.step();
        if !ok {
            self.cache.clear();
        }
        ok
    }
    fn flush(&mut self) -> bool {
        let ok = self.step();
        if ok {
            for (at, data) in std::mem::take(&mut self.cache) {
                self.data[at as usize] = data;
            }
        }
        ok
    }
}
