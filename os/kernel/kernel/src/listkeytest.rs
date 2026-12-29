// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! `[P-listkey]`: the renewed list under its own key, with keys made in the test.

use super::super::{decide, decide_for_dev, load_text, policy, reset_tables, signed_message};
use super::*;
use ed25519_compact::{KeyPair, Seed};

const DAY: u64 = 2_026_122_901;

fn sign(kp: &KeyPair, magic: &[u8; 8], tag: &[u8; 6], gen: u64, body: &[u8]) -> [u8; 512] {
    let d = boot_abi::sha256::digest(body);
    let s = kp.sk.sign(&signed_message(tag, gen, body.len() as u64, &d)[..], None);
    let mut f = [0u8; 512];
    f[..8].copy_from_slice(magic);
    f[8..16].copy_from_slice(&gen.to_le_bytes());
    f[16..24].copy_from_slice(&(body.len() as u64).to_le_bytes());
    f[24..56].copy_from_slice(&d);
    f[56..120].copy_from_slice(s.as_ref());
    f
}

/// Load a pair from memory in pieces of 7 bytes. None = the file is not there.
fn pair(key: Option<&[u8; 32]>, others: &[Option<[u8; 32]>], b: Option<(&[u8], Option<[u8; 512]>)>, a: Option<(&[u8], Option<[u8; 512]>)>) -> Info {
    let read = |body: &[u8], len: u64, f: &mut dyn FnMut(&[u8])| body.get(..len as usize).map(|x| x.chunks(7).for_each(|c| f(c)));
    let (rb, ra) = (|l: u64, f: &mut dyn FnMut(&[u8])| read(b?.0, l, f), |l: u64, f: &mut dyn FnMut(&[u8])| read(a?.0, l, f));
    load_pair(key, others, b.map(|(t, sig)| File { sig, cap: t.len() as u64, read: &rb }), a.map(|(t, sig)| File { sig, cap: t.len() as u64, read: &ra }))
}

#[inline(never)]
pub fn selftest() -> bool {
    use Verdict::*;
    let (list, oper) = (KeyPair::from_seed(Seed::new([0x61; 32])), KeyPair::from_seed(Seed::new([0x62; 32])));
    let (lk, ok): ([u8; 32], [u8; 32]) = (*list.pk, *oper.pk);
    let others = [Some(ok), None];
    let block: &[u8] = b"#! level=relaxed\n#! encrypted_dns=allow\n#! private_relay = block\n#! category=ads\n0.0.0.0 ads.renewed.example\n||shop.example^\nboth.example\nhookprobe.com\n#! category=trackers\ntrack.example\nmine.example\n#! category=malware\nbad.renewed.example\n#! category=phishing\nphish.example\n#! category=adult\nadult.example\n#! category=newone\nnew.example\n@@||fine.example^\n#! category=general\ngeneral.example\n";
    let allow: &[u8] = b"#! strict_adult=block\nok.shop.example\nblocked.example\n";
    let (sb, sa) = (sign(&list, BLOCK_MAGIC, BLOCK_TAG, DAY, block), sign(&list, ALLOW_MAGIC, ALLOW_TAG, DAY, allow));
    let good = || pair(Some(&lk), &others, Some((block, Some(sb))), Some((allow, Some(sa))));

    // the operator's list: one name blocked, one allowed, the settings
    load_text(b"#! private_relay=block\nblocked.example\n", b"mine.example\nboth.example\n");
    let before = policy();
    let i = good();
    let loaded = i.list == Ok(DAY) && i.skipped == 0 && i.truncated == 0 && tables().0.len() == 7 && tables().1.len() == 3;
    let works = decide(b"ads.renewed.example") == Blocked && decide(b"a.ads.renewed.example") == Blocked && decide(b"shop.example") == Blocked
        && decide(b"x.ok.shop.example") == AllowRule && decide(b"renewed.example") == Allowed
        && [(&b"ads.renewed.example"[..], CAT_ADS), (b"track.example", CAT_TRACKERS), (b"general.example", CAT_GENERAL)].iter().all(|&(n, c)| decide(n) == Blocked && super::super::category_of(n) == c);
    // a name in any other category is not taken; an exception under such a heading is
    let cats = i.category_ignored == 4 && decide(b"fine.example") == AllowRule
        && [&b"bad.renewed.example"[..], b"phish.example", b"adult.example", b"new.example"].iter().all(|n| decide(n) == Allowed && super::super::category_of(n) == CAT_NONE);
    let settings = i.settings_ignored == 4 && policy() == before;
    // the operator's list is asked first, both ways, and the floor is above both
    let first = decide(b"blocked.example") == Blocked && decide(b"mine.example") == AllowRule && decide(b"both.example") == AllowRule && decide(b"hookprobe.com") == Floor;
    // a device at `off` and the owner's own exception, as with the operator's list
    let mac = [0x02, 0, 0, 0, 0, 0x61];
    crate::ownerjournal::clear();
    crate::ownerjournal::test_rule(crate::ownerjournal::Kind::ShieldAllow, b"ads.renewed.example", Some(1));
    let owner = decide_for_dev(b"ads.renewed.example", 1, &mac) == AllowRule && decide_for_dev(b"shop.example", 1, &mac) == Blocked;
    crate::ownerjournal::clear();

    // refused: nothing of it is in use, and the operator's list goes on
    let refused = |i: Info, why: Why| i.list == Err(why) && tables().0.is_empty() && tables().1.is_empty() && decide(b"ads.renewed.example") == Allowed && decide(b"blocked.example") == Blocked;
    let mut changed = [0u8; 512];
    changed[..block.len()].copy_from_slice(block);
    changed[90] ^= 1;
    let changed = &changed[..block.len()];
    let bad_sig = refused(pair(Some(&lk), &others, Some((changed, Some(sb))), Some((allow, Some(sa)))), Why::Block(LoadErr::DigestMismatch))
        && refused(pair(Some(&lk), &others, Some((block, Some(sb))), Some((allow, None))), Why::Allow(LoadErr::SigMissing))
        && refused(pair(Some(&lk), &others, Some((block, Some(sign(&oper, BLOCK_MAGIC, BLOCK_TAG, DAY, block)))), Some((allow, Some(sa)))), Why::Block(LoadErr::BadSignature));
    // the operator's own BLOCK.SIG form and an allow signature in the block's place
    let mut as_block = sign(&list, ALLOW_MAGIC, ALLOW_TAG, DAY, block);
    as_block[..8].copy_from_slice(BLOCK_MAGIC);
    let form = refused(pair(Some(&lk), &others, Some((block, Some(sign(&list, b"HQBSIG1\0", b"HQBLK1", DAY, block)))), Some((allow, Some(sa)))), Why::Block(LoadErr::SigMalformed))
        && refused(pair(Some(&lk), &others, Some((block, Some(as_block))), Some((allow, Some(sa)))), Why::Block(LoadErr::BadSignature));
    let key = refused(pair(None, &others, Some((block, Some(sb))), Some((allow, Some(sa)))), Why::NoKey)
        && refused(pair(Some(&lk), &[None, Some(lk)], Some((block, Some(sb))), Some((allow, Some(sa)))), Why::KeyNotSeparate)
        && {
            // a key of small order (y = p - 1): R = the neutral element and S = 0 pass for a signature under such a key
            let mut weak = [0xffu8; 32];
            (weak[0], weak[31]) = (0xec, 0x7f);
            let forged = |mut s: [u8; 512]| {
                s[56..120].fill(0);
                s[56] = 1;
                s
            };
            refused(pair(Some(&weak), &others, Some((block, Some(forged(sb)))), Some((allow, Some(forged(sa))))), Why::WeakKey)
        };
    let halves = refused(pair(Some(&lk), &others, Some((block, Some(sb))), None), Why::HalfMissing)
        && refused(pair(Some(&lk), &others, None, None), Why::NoFiles)
        && refused(pair(Some(&lk), &others, Some((block, Some(sb))), Some((allow, Some(sign(&list, ALLOW_MAGIC, ALLOW_TAG, DAY + 1, allow))))), Why::PairDiffers);
    let date = [u64::MAX, 0, 20_261_229, 2_026_022_901, 2_026_130_101, 2_026_010_001, 2_026_122_900, 2_100_010_101].iter().all(|&g| {
        !is_number(g) && refused(pair(Some(&lk), &others, Some((block, Some(sign(&list, BLOCK_MAGIC, BLOCK_TAG, g, block)))), Some((allow, Some(sign(&list, ALLOW_MAGIC, ALLOW_TAG, g, allow))))), Why::BadNumber)
    }) && is_number(2_028_022_901) && is_number(2_099_123_199);
    let again = good().list == Ok(DAY) && decide(b"ads.renewed.example") == Blocked;
    let only = only_lists(&list, &lk);
    clear();
    unsafe { INFO = none(Why::NoFiles) };
    reset_tables();
    let gone = decide(b"ads.renewed.example") == Allowed;
    let pass = loaded && works && settings && cats && first && owner && bad_sig && form && key && halves && date && again && only && gone;
    arch_aarch64::_print(format_args!(
        " [P-listkey] {} — a renewed Shield list under a key that signs lists only (bench, Neuro doc 135): the signed pair loads={} blocks and allows by longest match, with categories={} | settings lines in it change nothing={} names marked malware, phishing, adult or unknown are not taken={} | the operator's list and the floor come first, both ways={} the owner's exception releases a name={} | refused, and nothing of it used: changed, unsigned or the operator's signature={} another file's signature={} no key, or a key that signs more={} half a pair or two numbers={} a number that is no day and counter={} | after a refusal the good pair loads={} | its signature passes for none of the 9 other signed files, even under its own key={}\n",
        if pass { "PASS" } else { "FAIL" }, loaded, works, settings, cats, first, owner, bad_sig, form, key, halves, date, again, only
    ));
    pass
}

/// The list key's signature over a body, given each other file's magic, checked by that file's own verifier with the
/// LIST key as if it were the right one: the tag alone refuses it.
#[inline(never)]
fn only_lists(kp: &KeyPair, key: &[u8; 32]) -> bool {
    let body = [b'a'; 4096];
    let d = boot_abi::sha256::digest(&body);
    [(BLOCK_MAGIC, BLOCK_TAG), (ALLOW_MAGIC, ALLOW_TAG)].iter().all(|(magic, tag)| {
        let s = sign(kp, magic, tag, DAY, &body);
        let with = |m: &[u8; 8]| {
            let mut x = s;
            x[..8].copy_from_slice(m);
            x
        };
        // POLICY.SIG has its own layout: generation, digest, signature
        let mut pol = [0u8; 512];
        pol[..8].copy_from_slice(b"HQPSIG1\0");
        pol[8..16].copy_from_slice(&s[8..16]);
        pol[16..48].copy_from_slice(&d);
        pol[48..112].copy_from_slice(&s[56..120]);
        let mut dig = |_: u64| Some(d);
        let itself = check_sig(magic, tag, &s, key, &mut dig).is_ok(); // the signature is a good one
        itself && check_sig(b"HQBSIG1\0", b"HQBLK1", &with(b"HQBSIG1\0"), key, &mut dig) == Err(LoadErr::BadSignature)
            && check_sig(b"HQASIG1\0", b"HQALW1", &with(b"HQASIG1\0"), key, &mut dig) == Err(LoadErr::BadSignature)
            && crate::ioc::check_sig(&with(b"HQISIG1\0"), key, &mut dig) == Err(LoadErr::BadSignature)
            && crate::oui::check_sig(&with(b"HQOSIG1\0"), key, &mut dig) == Err(LoadErr::BadSignature)
            && crate::devpolicy::check_sig(&with(b"HQDSIG1\0"), key, &body) == Err(LoadErr::BadSignature)
            && crate::rulepack::check_sig(&with(b"HQRSIG1\0"), key, &body).is_none()
            && crate::wificfg::check_sig(&with(b"HQWSIG1\0"), key, &body).is_none()
            && crate::policysig::verify_wan(&body, &with(b"HQNSIG1\0"), key) == Err(crate::policysig::SigErr::BadSignature)
            && crate::policysig::verify(&body, &pol, key, 0) == Err(crate::policysig::SigErr::BadSignature)
    })
}
