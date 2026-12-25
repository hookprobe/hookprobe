// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Beacons are built here from the 802.11 element layouts. None was captured from a radio.
use neuro_ownnet::*;

const US: [u8; 6] = [0x02, 0, 0, 0, 0, 1];
const THEM: [u8; 6] = [0x02, 0, 0, 0, 0, 9];
const CS_36_80: u16 = 42 | 0x2000 | 0xc000;
const CS_36_20: u16 = 36 | 0x1000 | 0xc000;
const CS_44_20: u16 = 44 | 0x1000 | 0xc000;
const CS_6_20: u16 = 6 | 0x1000;

fn el(id: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![id, body.len() as u8];
    v.extend(body);
    v
}
fn rsne(pairwise: &[u8], akms: &[u8]) -> Vec<u8> {
    let mut b = vec![1, 0, 0, 0x0f, 0xac, 4];
    for l in [pairwise, akms] {
        b.extend((l.len() as u16).to_le_bytes());
        for t in l {
            b.extend([0, 0x0f, 0xac, *t]);
        }
    }
    b.extend([0xc0, 0]);
    el(0x30, &b)
}
fn ies(name: &[u8], sec: &[u8]) -> Vec<u8> {
    [el(0, name), el(1, &[0x8c, 0x12, 0x98]), sec.to_vec(), el(0xdd, &[0x00, 0x10, 0x18, 2, 0])].concat()
}
fn own(security: Security) -> [Own<'static>; 1] {
    [Own { name: b"home", bssid: US, chanspec: CS_36_80, security }]
}
fn run(o: &[Own], bssid: [u8; 6], cs: u16, privacy: bool, ies: &[u8]) -> Case {
    decide(o, Some(3600), &Heard { bssid, chanspec: cs, privacy, ies }, |_, _| false)
}

#[test]
fn channels() {
    // metal values of ADR 0073: 0xd826 = 40 MHz, primary 36; 0xd926 = primary 40
    for (cs, want) in [(0xd826, 36), (0xd926, 40), (CS_36_80, 36), (CS_36_80 | 0x200, 44), (CS_44_20, 44), (50 | 0x2800 | 0xc000, 36), (50 | 0x2f00 | 0xc000, 64)] {
        assert_eq!(primary(cs), Some((true, want)), "{cs:#x}");
    }
    assert_eq!(primary(CS_6_20), Some((false, 6)));
    for bad in [36 | 0xc000, 36 | 0x1100 | 0xc000, 36 | 0x1000 | 0x4000, 0x1000, 2 | 0x2000 | 0xc000] {
        assert_eq!(primary(bad), None, "{bad:#x}");
    }
}

#[test]
fn r1_our_address() {
    let o = own(Security::SAE);
    let same = ies(b"home", &rsne(&[4], &[8]));
    assert_eq!(run(&o, US, CS_36_80, true, &same), Case::Own);
    // our own beacon may be reported at 20 MHz while we serve 80: same primary channel, not a copy
    assert_eq!(run(&o, US, CS_36_20, true, &same), Case::Own);
    assert_eq!(run(&o, US, CS_44_20, true, &same), Case::AddressCopy(Misfit::Channel));
    assert_eq!(run(&o, US, CS_6_20, true, &same), Case::AddressCopy(Misfit::Channel));
    assert_eq!(run(&o, US, CS_36_20, true, &ies(b"shop", &rsne(&[4], &[8]))), Case::AddressCopy(Misfit::Name));
    assert_eq!(run(&o, US, CS_36_20, false, &ies(b"home", &[])), Case::AddressCopy(Misfit::Security));
    // with no elements at all (what the live scan keeps today) the channel still decides
    assert_eq!(run(&o, US, CS_44_20, false, &[]), Case::AddressCopy(Misfit::Channel));
    // an unknown channel encoding is no evidence
    assert_eq!(run(&o, US, 36 | 0xc000, true, &same), Case::Own);
}

#[test]
fn settling_after_our_own_change() {
    let o = own(Security::SAE);
    let h = Heard { bssid: US, chanspec: CS_44_20, privacy: true, ies: &[] };
    for t in [None, Some(0), Some(SETTLE_S - 1)] {
        assert_eq!(decide(&o, t, &h, |_, _| false), Case::Settling);
    }
    assert_eq!(decide(&o, Some(SETTLE_S), &h, |_, _| false), Case::AddressCopy(Misfit::Channel));
}

#[test]
fn r2_and_r3() {
    let wpa1 = el(0xdd, &[0x00, 0x50, 0xf2, 0x01, 1, 0]);
    let (sae, psk, both) = (rsne(&[4], &[8]), rsne(&[4], &[2]), rsne(&[4], &[2, 8]));
    let weak = Case::WeakerSecurity;
    let same = |s| Case::SameName(Some(s));
    let mixed = Security::PSK.with(Security::SAE);
    for (ours, theirs, privacy, want) in [
        (Security::SAE, &sae, true, same(Security::SAE)),
        (Security::SAE, &both, true, weak(mixed)),
        (Security::SAE, &psk, true, weak(Security::PSK)),
        (Security::SAE, &wpa1, true, weak(Security::WPA1)),
        (Security::SAE, &vec![], false, weak(Security::OPEN)),
        (Security::SAE, &rsne(&[4], &[18]), true, weak(Security::OWE)),
        (Security::SAE, &rsne(&[4], &[1]), true, same(Security::EAP)),
        (mixed, &psk, true, weak(Security::PSK)),
        (mixed, &both, true, same(mixed)),
        (mixed, &sae, true, same(Security::SAE)),
        (Security::PSK, &psk, true, same(Security::PSK)),
        (Security::PSK, &both, true, same(mixed)),
        (Security::PSK, &rsne(&[4, 2], &[2]), true, weak(Security::PSK.with(Security::WPA1))),
        (Security::OPEN, &vec![], false, same(Security::OPEN)),
        // a method we do not know: never called weaker unless something it offers is
        (Security::SAE, &rsne(&[4], &[99]), true, same(Security::OTHER)),
        (Security::SAE, &rsne(&[4], &[99, 2]), true, weak(Security::OTHER.with(Security::PSK))),
        (mixed, &rsne(&[4], &[99, 2]), true, same(Security::OTHER.with(Security::PSK))),
    ] {
        assert_eq!(run(&own(ours), THEM, CS_44_20, privacy, &ies(b"home", theirs)), want, "{ours:?} {theirs:x?}");
    }
}

#[test]
fn what_cannot_be_read_is_never_called_weaker() {
    let o = own(Security::SAE);
    let full = ies(b"home", &rsne(&[4], &[8]));
    for n in 0..full.len() {
        let c = run(&o, THEM, CS_44_20, true, &full[..n]);
        assert!(!matches!(c, Case::WeakerSecurity(_) | Case::Own), "cut at {n}: {c:?}");
    }
    // needs a key, does not say which kind
    assert_eq!(run(&o, THEM, CS_44_20, true, &ies(b"home", &[])), Case::SameName(None));
    // two RSN elements, a wrong version, a list running past the end, an empty list
    let two = [rsne(&[4], &[2]), rsne(&[4], &[8])].concat();
    for bad in [two, el(0x30, &[2, 0]), el(0x30, &[1, 0, 0, 0x0f, 0xac, 4, 9, 0]), rsne(&[4], &[]), el(0x30, &[1])] {
        assert_eq!(run(&o, THEM, CS_44_20, true, &ies(b"home", &bad)), Case::SameName(None), "{bad:x?}");
    }
}

#[test]
fn other_networks() {
    let o = own(Security::SAE);
    assert_eq!(run(&o, THEM, CS_44_20, false, &ies(b"cafe", &[])), Case::Other);
    assert_eq!(run(&o, THEM, CS_44_20, false, &ies(b"home ", &[])), Case::Other); // look-alike names are not covered
    assert_eq!(run(&o, THEM, CS_44_20, false, &ies(b"", &[])), Case::Hidden);
    assert_eq!(run(&o, THEM, CS_44_20, false, &ies(&[0; 4], &[])), Case::Hidden);
    assert_eq!(run(&o, THEM, CS_44_20, false, &[]), Case::Unreadable);
    assert_eq!(run(&[], THEM, CS_44_20, false, &ies(b"home", &[])), Case::Other);
}

#[test]
fn two_networks_of_ours_with_one_name() {
    // 2.4 GHz still WPA2, 5 GHz WPA3: a WPA2 network with that name is no weaker than what we send ourselves
    let o = [own(Security::SAE)[0], Own { name: b"home", bssid: [2, 0, 0, 0, 0, 2], chanspec: CS_6_20, security: Security::PSK }];
    assert_eq!(run(&o, THEM, CS_44_20, true, &ies(b"home", &rsne(&[4], &[2]))), Case::SameName(Some(Security::PSK)));
    assert_eq!(run(&o, THEM, CS_44_20, false, &ies(b"home", &[])), Case::WeakerSecurity(Security::OPEN));
}

#[test]
fn a_known_network_that_turns_weaker_is_not_known() {
    let o = own(Security::SAE);
    let known = |b: &[u8; 6], s: Option<Security>| *b == THEM && s == Some(Security::SAE);
    let go = |sec: &[u8], privacy| decide(&o, Some(3600), &Heard { bssid: THEM, chanspec: CS_44_20, privacy, ies: &ies(b"home", sec) }, known);
    assert_eq!(go(&rsne(&[4], &[8]), true), Case::Known);
    assert_eq!(go(&[], false), Case::WeakerSecurity(Security::OPEN));
}

/// The stated limits, kept as a test so that nobody reads more into a quiet result.
#[test]
fn copies_this_crate_cannot_see() {
    let o = own(Security::SAE);
    let copy = ies(b"home", &rsne(&[4], &[8]));
    assert_eq!(run(&o, US, CS_36_80, true, &copy), Case::Own);
    assert_eq!(run(&o, THEM, CS_36_80, true, &copy), Case::SameName(Some(Security::SAE)));
}

/// A whole event payload: the board session's parser, then this crate.
#[test]
fn from_raw_scan_result_bytes() {
    let list = ies(b"home", &rsne(&[4], &[2]));
    let mut bi = vec![0u8; 128];
    bi.extend(&list);
    let len = bi.len() as u32;
    bi[0..4].copy_from_slice(&109u32.to_le_bytes());
    bi[4..8].copy_from_slice(&len.to_le_bytes());
    bi[8..14].copy_from_slice(&THEM);
    bi[16..18].copy_from_slice(&0x0011u16.to_le_bytes());
    bi[72..74].copy_from_slice(&CS_44_20.to_le_bytes());
    bi[78..80].copy_from_slice(&(-60i16).to_le_bytes());
    bi[116..118].copy_from_slice(&128u16.to_le_bytes());
    bi[120..124].copy_from_slice(&(list.len() as u32).to_le_bytes());
    let mut er = vec![0u8; 12];
    er[10] = 1;
    er.extend(&bi);
    let b = rid_ingest::escan::bss_from_escan_result(&er).unwrap();
    let h = Heard { bssid: b.bssid, chanspec: b.chanspec, privacy: bi[16] & 0x10 != 0, ies: b.ies };
    assert_eq!(decide(&own(Security::SAE), Some(3600), &h, |_, _| false), Case::WeakerSecurity(Security::PSK));
}

#[test]
fn hostile_bytes_never_panic() {
    let o = own(Security::SAE);
    let base = ies(b"home", &rsne(&[4], &[2, 8]));
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..400_000 {
        let mut b = base.clone();
        for _ in 0..1 + next() % 4 {
            let i = next() as usize % b.len();
            b[i] = next() as u8;
        }
        b.truncate(next() as usize % (base.len() + 1));
        let r = next();
        let c = run(&o, if r & 1 == 0 { US } else { THEM }, r as u16, r & 2 == 0, &b);
        seen.insert(format!("{c:?}").split('(').next().unwrap().to_string());
    }
    assert!(seen.len() >= 6, "{seen:?}");
}
