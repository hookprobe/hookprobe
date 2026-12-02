// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Scratch: write the explainer prompt's parts, exactly as hnx-lm `entry` builds them (neuro-contract).
// Usage: promptparts <context file> <out dir>
use neuro_contract::{context_ids, guard, write_system, IdList, Lang, Out, CHAT_ASSISTANT, CHAT_SYSTEM, CHAT_USER, USER_HEAD, USER_MID};
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let ctx = std::fs::read_to_string(&a[1]).unwrap();
    let ctx = ctx.trim_end_matches('\n');
    let mut shown = vec![0u8; ctx.len() * 4 + 256];
    let mut o = Out::new(&mut shown);
    guard::guard_a(ctx.as_bytes(), &mut o).unwrap();
    let n = o.n;
    let shown = shown[..n].to_vec();
    let (mut f, mut e) = (IdList::new(), IdList::new());
    context_ids(&shown, &mut f, &mut e).unwrap();
    let sys = |f: &IdList, e: &IdList| { let mut b = vec![0u8; 1 << 16]; let mut o = Out::new(&mut b); write_system(Lang::En, f, e, true, &mut o).unwrap(); let n = o.n; b.truncate(n); b };
    let d = &a[2];
    std::fs::write(format!("{d}/sys_window.txt"), sys(&f, &e)).unwrap();
    std::fs::write(format!("{d}/sys_empty.txt"), sys(&IdList::new(), &IdList::new())).unwrap();
    let mut full = Vec::new();
    full.extend_from_slice(CHAT_SYSTEM.as_bytes()); full.extend(sys(&f, &e));
    for p in [CHAT_USER.as_bytes(), USER_HEAD.as_bytes(), &shown[..], USER_MID.as_bytes(), b"Assess this window.", CHAT_ASSISTANT.as_bytes()] { full.extend_from_slice(p); }
    std::fs::write(format!("{d}/prompt.txt"), &full).unwrap();
    std::fs::write(format!("{d}/shown.txt"), &shown).unwrap();
    println!("prompt {} B, system(window) {} B, system(empty) {} B, shown {} B", full.len(), sys(&f, &e).len(), sys(&IdList::new(), &IdList::new()).len(), shown.len());
}
