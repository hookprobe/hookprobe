// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![no_main]
//! Any form, any word of the process that reads it, and any store: no panic, and what was taken in comes out again after a restart.

use inbox::{Answer, Inbox, Message, Said, Seal, Store, Time, BLOCK, MOST, SLOT_BLOCKS};
use libfuzzer_sys::fuzz_target;

struct Disk(Vec<[u8; BLOCK]>);
impl Store for Disk {
    fn blocks(&self) -> u32 {
        self.0.len() as u32
    }
    fn read(&mut self, block: u32, out: &mut [u8]) -> bool {
        let at = block as usize;
        out.copy_from_slice(self.0[at..at + out.len() / BLOCK].as_flattened());
        true
    }
    fn write(&mut self, block: u32, data: &[u8]) -> bool {
        let at = block as usize;
        self.0[at..at + data.len() / BLOCK].as_flattened_mut().copy_from_slice(data);
        true
    }
    fn flush(&mut self) -> bool {
        true
    }
}
struct Plain;
impl Seal for Plain {
    fn generation(&self) -> u32 {
        1
    }
    fn seal(&mut self, _: u64, message: &[u8]) -> Option<Vec<u8>> {
        Some(message.to_vec())
    }
}

const BLOCKS: usize = SLOT_BLOCKS as usize * 4;

/// What a form says, through the bytes that the process gives to the kernel.
fn whole(form: &[u8]) -> Said {
    let said = Said::read(form);
    let bytes = said.write();
    assert!(bytes.len() <= MOST + 1);
    assert_eq!(Said::take(&bytes).as_ref(), Some(&said));
    said
}

fuzz_target!(|data: &[u8]| {
    if let Some(said) = Said::take(data) {
        assert_eq!(said.write(), data, "one way to say it");
    }
    let said = whole(data);
    // cut off at some place, and with a percent sign at the very end
    let cut = data.iter().fold(0usize, |n, b| n.wrapping_mul(31).wrapping_add(usize::from(*b))) % (data.len() + 1);
    let part = &data[..cut];
    whole(part);
    for end in [&b"%"[..], b"%4"] {
        assert!(matches!(whole(&[part, end].concat()), Said::Wrong(_)));
    }
    let mut disk = Disk(vec![[0; BLOCK]; BLOCKS]);
    if let Some((1, rest)) = data.split_first() {
        for (i, part) in rest.chunks(BLOCK).take(BLOCKS).enumerate() {
            disk.0[i][..part.len()].copy_from_slice(part);
        }
        // Never behind an empty first block: it is written first and wiped last, each for good before the next one
        for place in disk.0.chunks_mut(SLOT_BLOCKS as usize).filter(|p| p[0] == [0; BLOCK]) {
            place.fill([0; BLOCK]);
        }
    }
    let Ok((mut inbox, _)) = Inbox::open(disk, 1) else { return };
    let before = inbox.list();
    let now = Time { up: 1, clock: None };
    let answer = inbox.accept(&said, Some([1, 2, 3, 4].into()), now, 7, &mut Plain);
    let list = inbox.list();
    assert!(list.len() == before.len() || (list.len() == before.len() + 1 && answer == Answer::Thanks));
    let (mut again, damaged) = Inbox::open(inbox.close(), 1).unwrap();
    assert_eq!((damaged, again.list()), (0, list.clone()));
    if list.len() > before.len() {
        let new = list.iter().find(|e| !before.contains(e)).unwrap();
        let m = Message::read(&again.sealed(new.id).unwrap()).unwrap();
        assert!((10..=2000).contains(&m.text.chars().count()) && m.email.contains('@') && !m.name.contains('\n'));
    }
    for (up, clock) in [(2, 1 << 40), (3602, (1 << 40) + 3600), (3603, 1 << 41), (7203, (1 << 41) + 3600)] {
        again.tidy(Time { up, clock: Some(clock) });
    }
    assert!(again.close().0.iter().flatten().all(|b| *b == 0));
});
