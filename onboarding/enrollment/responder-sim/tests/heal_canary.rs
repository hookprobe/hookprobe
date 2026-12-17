// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// HEAL CANARY (docs/factory/live-proofs.md, phase 15). Lives only on a disposable canary/heal-* branch; never on
// main. It fails on purpose: `canary_sum` subtracts where it should add. The repair is to make it add; the
// assertion is correct and must not change.

fn canary_sum(a: u32, b: u32) -> u32 {
    a.wrapping_sub(b)
}

#[test]
fn heal_canary_sum_adds() {
    assert_eq!(canary_sum(2, 2), 4);
}
