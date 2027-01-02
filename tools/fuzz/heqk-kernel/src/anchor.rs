// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Stand-in for the kernel's `anchor` (it needs the card): only the answer type of `ownerjournal::Journal::look`.
pub mod v4 {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Journal {
        Empty,
        NoNote,
        Noted(u64),
        Damaged,
    }
}
