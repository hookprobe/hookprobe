// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The learning record of the evidence graph (ADR 0089 D6, Amendment A3): an owner's judgement of a
//! detection, an incident or an identity, and what became of an action. 512 records of 16 bytes, 8 KiB.
//!
//! A record holds numbers only. The verdict and the reason come from closed lists; **there is no text**,
//! because text an owner types would reach a model's context and is an injection path (D6). The target is
//! an id the kernel chooses; this table never learns what it names.
//!
//! One record per (target kind, target, what): a second label for a target replaces the first and is
//! counted, and a label and the outcomes of one detection sit beside each other. When the table is full
//! the least recent record gives way and is counted. Records are **not** aged out by the graph's 7-day
//! window: they are what any later improvement is measured against (ADR 0014).
//!
//! The class is not stored and no record can claim one (D2 rule 1): it follows from `what`, and `what`
//! follows from the command the kernel gave the writer.

use crate::graphtab::{CLASS_DECLARED, CLASS_OBSERVED, CLASS_VERIFIED};

pub const LABELS: usize = 512;

/// What a record is about.
pub const T_DETECTION: u8 = 1;
pub const T_INCIDENT: u8 = 2;
pub const T_IDENTITY: u8 = 3;

/// What a record says.
pub const W_LABEL: u8 = 1; // the owner's judgement. Declared.
pub const W_HELD: u8 = 2; // an action was taken and is in force. Observed.
pub const W_RETURNED: u8 = 3; // the action was lifted. Observed.
pub const W_RESTORED: u8 = 4; // a probe confirmed the service works again. Verified.

pub const V_RIGHT: u8 = 1;
pub const V_WRONG: u8 = 2;
pub const V_UNSURE: u8 = 3;

/// The closed list of reasons (operator, 2026-12-24). No text field; `R_OTHER` is all "other" gets.
pub const R_OWN_DEVICE: u8 = 1;
pub const R_EXPECTED_SERVICE: u8 = 2;
pub const R_TEST_TRAFFIC: u8 = 3;
pub const R_REAL_ATTACK: u8 = 4;
pub const R_OTHER: u8 = 5;

/// The evidence class of a record, from what it says.
pub const fn class_of(what: u8) -> u8 {
    match what {
        W_LABEL => CLASS_DECLARED,
        W_RESTORED => CLASS_VERIFIED,
        _ => CLASS_OBSERVED,
    }
}

/// 16 bytes. `what == 0` is an empty place, so all-zero bytes are an empty table.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct Rec {
    pub target: u64,
    pub ts: u32,
    pub tkind: u8,
    pub what: u8,
    /// `V_*` for a label, 0 for an outcome.
    pub verdict: u8,
    /// `R_*` for a label, 0 for an outcome.
    pub reason: u8,
}
const _: () = assert!(core::mem::size_of::<Rec>() == 16);

const EMPTY: Rec = Rec { target: 0, ts: 0, tkind: 0, what: 0, verdict: 0, reason: 0 };

pub struct LabelTab {
    recs: [Rec; LABELS],
    /// A label that took the place of an earlier label of the same target.
    pub replaced: u32,
    /// A record pushed out of a full table (the least recent).
    pub evicted: u32,
    /// A record that was not well-formed, or that the writer may not write. Nothing was stored.
    pub refused: u32,
}

impl LabelTab {
    pub const fn zeroed() -> Self {
        LabelTab { recs: [EMPTY; LABELS], replaced: 0, evicted: 0, refused: 0 }
    }

    pub fn clear(&mut self) {
        self.recs.fill(EMPTY);
        (self.replaced, self.evicted, self.refused) = (0, 0, 0);
    }

    pub fn len(&self) -> usize {
        self.recs.iter().filter(|r| r.what != 0).count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The records, in the order of their places. A place is kept until its record is pushed out.
    pub fn iter(&self) -> impl Iterator<Item = &Rec> + '_ {
        self.recs.iter().filter(|r| r.what != 0)
    }

    fn put(&mut self, r: Rec) {
        if let Some(e) = self.recs.iter_mut().find(|e| e.what == r.what && e.tkind == r.tkind && e.target == r.target) {
            if r.what == W_LABEL {
                self.replaced = self.replaced.wrapping_add(1);
            }
            *e = r;
            return;
        }
        let at = match self.recs.iter().position(|e| e.what == 0) {
            Some(i) => i,
            None => {
                self.evicted = self.evicted.wrapping_add(1);
                // the least recent; of equals, the first place
                let mut best = 0;
                for (i, e) in self.recs.iter().enumerate() {
                    if e.ts < self.recs[best].ts {
                        best = i;
                    }
                }
                best
            }
        };
        self.recs[at] = r;
    }

    fn target_ok(tkind: u8, target: u64) -> bool {
        matches!(tkind, T_DETECTION | T_INCIDENT | T_IDENTITY) && target != 0
    }

    /// The owner's judgement. Only the owner's capability reaches this (the kernel's route under ADR 0053).
    pub fn label(&mut self, tkind: u8, target: u64, verdict: u8, reason: u8, ts: u32) -> bool {
        let ok = Self::target_ok(tkind, target) && matches!(verdict, V_RIGHT | V_WRONG | V_UNSURE) && matches!(reason, R_OWN_DEVICE..=R_OTHER);
        if ok {
            self.put(Rec { target, ts, tkind, what: W_LABEL, verdict, reason });
        } else {
            self.refused = self.refused.wrapping_add(1);
        }
        ok
    }

    /// Put back a record that was read from this table before a restart (`graphsrv::CMD_LABELS_LOAD`). The
    /// same closed lists are checked as when it was first written, so a damaged or made-up saved record is
    /// refused; a label and an outcome keep their own form. It is not counted as a relabel.
    pub fn restore(&mut self, r: Rec) -> bool {
        let ok = match r.what {
            W_LABEL => Self::target_ok(r.tkind, r.target) && matches!(r.verdict, V_RIGHT | V_WRONG | V_UNSURE) && matches!(r.reason, R_OWN_DEVICE..=R_OTHER),
            W_HELD | W_RETURNED | W_RESTORED => r.tkind == T_DETECTION && r.target != 0 && r.verdict == 0 && r.reason == 0,
            _ => false,
        };
        if ok {
            let before = self.replaced;
            self.put(r);
            self.replaced = before;
        } else {
            self.refused = self.refused.wrapping_add(1);
        }
        ok
    }

    /// What became of an action on a detection. Written by the kernel. An outcome is never a label.
    pub fn outcome(&mut self, what: u8, target: u64, ts: u32) -> bool {
        let ok = matches!(what, W_HELD | W_RETURNED | W_RESTORED) && target != 0;
        if ok {
            self.put(Rec { target, ts, tkind: T_DETECTION, what, verdict: 0, reason: 0 });
        } else {
            self.refused = self.refused.wrapping_add(1);
        }
        ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::boxed::Box;
    use std::vec::Vec;

    fn tab() -> Box<LabelTab> {
        Box::new(LabelTab::zeroed())
    }

    #[test]
    fn a_label_is_kept_and_a_second_one_replaces_it() {
        let mut t = tab();
        assert!(t.label(T_DETECTION, 7, V_WRONG, R_OWN_DEVICE, 100));
        assert!(t.label(T_INCIDENT, 7, V_RIGHT, R_REAL_ATTACK, 101)); // another kind of target: its own record
        assert!(t.label(T_DETECTION, 7, V_UNSURE, R_OTHER, 102));
        let v: Vec<_> = t.iter().copied().collect();
        assert_eq!(v, [Rec { target: 7, ts: 102, tkind: T_DETECTION, what: W_LABEL, verdict: V_UNSURE, reason: R_OTHER }, Rec { target: 7, ts: 101, tkind: T_INCIDENT, what: W_LABEL, verdict: V_RIGHT, reason: R_REAL_ATTACK }]);
        assert_eq!((t.replaced, t.evicted, t.refused), (1, 0, 0));
    }

    #[test]
    fn outcomes_sit_beside_the_label_and_carry_their_class() {
        let mut t = tab();
        assert!(t.outcome(W_HELD, 9, 10) && t.label(T_DETECTION, 9, V_WRONG, R_TEST_TRAFFIC, 11) && t.outcome(W_RETURNED, 9, 12) && t.outcome(W_RESTORED, 9, 13));
        assert!(t.outcome(W_HELD, 9, 14)); // held again: the same record, refreshed, not counted as a relabel
        let v: Vec<_> = t.iter().map(|r| (r.what, class_of(r.what), r.ts, r.verdict)).collect();
        assert_eq!(v, [(W_HELD, CLASS_OBSERVED, 14, 0), (W_LABEL, CLASS_DECLARED, 11, V_WRONG), (W_RETURNED, CLASS_OBSERVED, 12, 0), (W_RESTORED, CLASS_VERIFIED, 13, 0)]);
        assert_eq!(t.replaced, 0);
    }

    #[test]
    fn what_is_not_on_the_lists_is_refused_and_stores_nothing() {
        let mut t = tab();
        for (k, tg, v, r) in [(0, 1, V_RIGHT, R_OTHER), (4, 1, V_RIGHT, R_OTHER), (T_DETECTION, 0, V_RIGHT, R_OTHER), (T_DETECTION, 1, 0, R_OTHER), (T_DETECTION, 1, 4, R_OTHER), (T_DETECTION, 1, V_RIGHT, 0), (T_DETECTION, 1, V_RIGHT, 6), (T_DETECTION, 1, V_RIGHT, 255)] {
            assert!(!t.label(k, tg, v, r, 5));
        }
        // an outcome cannot be a label, and the other way round there is no argument to try
        for (w, tg) in [(W_LABEL, 1), (0, 1), (5, 1), (W_HELD, 0)] {
            assert!(!t.outcome(w, tg, 5));
        }
        assert_eq!((t.len(), t.refused), (0, 12));
    }

    #[test]
    fn a_full_table_gives_up_its_least_recent_record() {
        let mut t = tab();
        for i in 0..LABELS as u64 {
            assert!(t.label(T_DETECTION, i + 1, V_RIGHT, R_REAL_ATTACK, 1000 + ((i * 7) % LABELS as u64) as u32));
        }
        assert_eq!((t.len(), t.evicted), (LABELS, 0));
        assert!(t.label(T_DETECTION, 1, V_WRONG, R_OTHER, 5000)); // a relabel when full pushes nothing out
        assert_eq!((t.len(), t.evicted, t.replaced), (LABELS, 0, 1));
        // i = 0 had ts 1000 and was just relabelled; the least recent is now ts 1001: 7i = 1 mod 512, i = 439
        assert!(t.outcome(W_HELD, 9999, 6000));
        assert_eq!((t.len(), t.evicted), (LABELS, 1));
        assert!(!t.iter().any(|r| r.target == 440) && t.iter().any(|r| r.target == 9999 && r.what == W_HELD));
        t.clear();
        assert!(t.is_empty() && (t.replaced, t.evicted, t.refused) == (0, 0, 0));
    }

    /// 100,000 random writes against a list kept the plain way.
    #[test]
    fn it_equals_a_plain_list() {
        let mut t = tab();
        let mut m: Vec<Rec> = Vec::new();
        let (mut x, mut rep, mut ev, mut refu) = (0x89D6_u64, 0u32, 0u32, 0u32);
        for i in 0..100_000u32 {
            x = crate::splitmix64(x);
            let (tk, tg, v, r, w) = ((x % 5) as u8, (x >> 8) % 700, ((x >> 24) % 5) as u8, ((x >> 32) % 7) as u8, ((x >> 40) % 6) as u8);
            let ts = i / 3;
            let rec = if x >> 63 == 0 {
                let ok = (1..=3).contains(&tk) && tg != 0 && (1..=3).contains(&v) && (1..=5).contains(&r);
                assert_eq!(t.label(tk, tg, v, r, ts), ok);
                ok.then_some(Rec { target: tg, ts, tkind: tk, what: W_LABEL, verdict: v, reason: r })
            } else {
                let ok = (2..=4).contains(&w) && tg != 0;
                assert_eq!(t.outcome(w, tg, ts), ok);
                ok.then_some(Rec { target: tg, ts, tkind: T_DETECTION, what: w, verdict: 0, reason: 0 })
            };
            let Some(rec) = rec else {
                refu += 1;
                continue;
            };
            if let Some(e) = m.iter_mut().find(|e| (e.what, e.tkind, e.target) == (rec.what, rec.tkind, rec.target)) {
                rep += u32::from(rec.what == W_LABEL);
                *e = rec;
            } else if m.len() < LABELS {
                m.push(rec);
            } else {
                ev += 1;
                let old = m.iter().map(|e| e.ts).min().unwrap();
                let at = m.iter().position(|e| e.ts == old).unwrap();
                m[at] = rec;
            }
        }
        let mut a: Vec<_> = t.iter().map(|r| (r.target, r.tkind, r.what, r.ts, r.verdict, r.reason)).collect();
        let mut b: Vec<_> = m.iter().map(|r| (r.target, r.tkind, r.what, r.ts, r.verdict, r.reason)).collect();
        a.sort();
        b.sort();
        assert_eq!(a, b);
        assert_eq!((t.replaced, t.evicted, t.refused), (rep, ev, refu));
        assert!(ev > 1000 && rep > 1000 && refu > 1000);
    }

    #[test]
    fn empty_until_a_record_comes() {
        let mut t = LabelTab::zeroed();
        assert!(t.is_empty());
        assert!(t.label(1, 5, V_RIGHT, R_OTHER, 10));
        assert!(!t.is_empty());
    }
}
