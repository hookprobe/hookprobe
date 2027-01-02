// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
use super::*;

const CFG: Config = Config { block: 100, answer_within_us: 1_000, tries: 3, gap_us: 50 };
const M: [u8; 32] = [7; 32];

fn image(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 % 251) as u8).collect()
}
fn fetch(len: usize) -> Fetch {
    Fetch::new(CFG, Image { length: len as u32, measurement: M }).unwrap()
}
fn answer(request: &[u8], image: &[u8]) -> Vec<u8> {
    let mut out = [0; HEADER_LEN + MAX_BLOCK];
    let n = serve(request, &M, image, &mut out).unwrap();
    out[..n].to_vec()
}
fn asked(f: &mut Fetch, now: u64) -> [u8; HEADER_LEN] {
    match f.step(now) {
        Step::Ask(r) => r,
        other => panic!("{other:?}"),
    }
}

#[test]
fn an_image_of_any_length_arrives_whole_and_in_order() {
    for len in [1, 99, 100, 101, 200, 1_234] {
        let (img, mut f, mut got, mut now, mut requests) = (image(len), fetch(len), Vec::new(), 0, 0);
        while !f.whole() {
            let r = asked(&mut f, now);
            requests += 1;
            let a = answer(&r, &img);
            let b = f.on_block(&a).unwrap();
            assert_eq!(b.offset as usize, got.len());
            got.extend_from_slice(b.bytes);
            assert_eq!((b.last, f.taken() as usize), (got.len() == len, got.len()));
            // the next one only after the gap
            assert_eq!(f.step(now + CFG.gap_us - 1), Step::Nothing);
            now += CFG.gap_us;
        }
        assert_eq!((got, requests), (img, len.div_ceil(100)));
        assert_eq!(f.step(u64::MAX), Step::Nothing, "a whole image is not asked about");
    }
}

#[test]
fn the_layout_is_the_one_in_the_table() {
    let m: [u8; 32] = core::array::from_fn(|i| i as u8 + 1);
    let mut f = Fetch::new(CFG, Image { length: 0x0102_0304, measurement: m }).unwrap();
    f.taken = 0x0102_0300;
    let r = asked(&mut f, 0);
    assert_eq!(r, [0, 0, 1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0x00, 0x03, 0x02, 0x01, 4, 0, 0, 0]);
    let mut out = [0; 64];
    let mut short = r;
    short[12..16].copy_from_slice(&[2, 0, 0, 0]);
    let n = serve(&short, &m, &[9, 8, 7, 6], &mut out).unwrap();
    assert_eq!(out[..n], [0, 0, 2, 0, 1, 2, 3, 4, 5, 6, 7, 8, 2, 0, 0, 0, 2, 0, 0, 0, 7, 6]);
}

#[test]
fn a_block_that_does_not_come_is_asked_for_again_and_then_the_fetch_has_failed() {
    let mut f = fetch(300);
    let first = asked(&mut f, 0);
    assert_eq!(f.step(999), Step::Nothing);
    assert_eq!(asked(&mut f, 1_000), first);
    assert_eq!(asked(&mut f, 2_000), first);
    assert_eq!(f.step(2_999), Step::Nothing);
    // a late answer is still good, and the next block has all its tries
    let mut late = f;
    assert!(late.on_block(&answer(&first, &image(300))).is_ok());
    for now in [3_000, 4_000, 5_000] {
        assert_ne!(asked(&mut late, now), first);
    }
    assert_eq!(late.step(6_000), Step::Failed);
    assert_eq!(f.step(3_000), Step::Failed);
    assert_eq!(f.step(3_001), Step::Failed);
    assert_eq!(f.on_block(&answer(&first, &image(300))), Err(Refusal::NotAsked), "failed stays failed");
}

#[test]
fn a_gap_longer_than_the_wait_holds_for_a_repeat_too() {
    let mut f = Fetch::new(Config { gap_us: 5_000, ..CFG }, Image { length: 10, measurement: M }).unwrap();
    asked(&mut f, 0);
    assert_eq!(f.step(4_999), Step::Nothing);
    asked(&mut f, 5_000);
}

#[test]
fn a_new_channel_goes_on_where_the_old_one_ended() {
    let (img, mut f) = (image(300), fetch(300));
    let r = asked(&mut f, 0);
    f.on_block(&answer(&r, &img)).unwrap();
    asked(&mut f, 100);
    asked(&mut f, 1_100);
    let r = asked(&mut f, 2_100);
    f.link_down();
    assert_eq!(f.on_block(&answer(&r, &img)), Err(Refusal::NotAsked), "nothing is asked for yet");
    // at once, and with three tries
    for now in [2_150, 3_150, 4_150] {
        assert_eq!(asked(&mut f, now), r);
    }
    assert_eq!(f.step(5_150), Step::Failed);
}

#[test]
fn only_the_block_that_was_asked_for_is_taken() {
    let (img, mut f) = (image(300), fetch(300));
    let r = asked(&mut f, 0);
    let good = answer(&r, &img);
    let with = |at: usize, v: u8| {
        let mut d = good.clone();
        d[at] = v;
        d
    };
    let mut shorter = good[..good.len() - 1].to_vec();
    shorter[16] = 99;
    let cases = [
        (good[..HEADER_LEN - 1].to_vec(), Refusal::Malformed),
        (vec![], Refusal::Malformed),
        (r.to_vec(), Refusal::Malformed),
        (with(0, 1), Refusal::UnknownVersion { major: 1 }),
        (with(3, 1), Refusal::Malformed),
        (with(18, 1), Refusal::Malformed),
        (with(19, 1), Refusal::Malformed),
        (with(11, 8), Refusal::NotAsked),
        (with(12, 1), Refusal::NotAsked),
        (with(16, 99), Refusal::Malformed),
        (good[..good.len() - 1].to_vec(), Refusal::Malformed),
        (shorter, Refusal::NotAsked),
    ];
    for (d, why) in cases {
        assert_eq!(f.on_block(&d), Err(why), "{:?}", &d[..d.len().min(HEADER_LEN)]);
        assert_eq!(f.taken(), 0);
    }
    // a later minor version may use the reserved bytes
    let mut later = f;
    let mut d = with(1, 1);
    d[3] = 5;
    assert!(later.on_block(&d).is_ok());
    assert!(f.on_block(&good).is_ok());
    assert_eq!(f.on_block(&good), Err(Refusal::NotAsked), "the same block twice");
}

#[test]
fn a_node_that_no_longer_has_the_image_ends_the_fetch() {
    let mut f = fetch(300);
    let r = asked(&mut f, 0);
    let mut out = [0; HEADER_LEN];
    assert_eq!(serve(&r, &[8; 32], &image(300), &mut out), Some(HEADER_LEN));
    assert_eq!(f.on_block(&out), Err(Refusal::Gone));
    assert_eq!(f.step(0), Step::Failed);
}

#[test]
fn a_node_reads_no_further_than_its_image() {
    let (img, mut out) = (image(50), [0; HEADER_LEN + MAX_BLOCK]);
    for (offset, want, given) in [(0, 50, 50), (0, 51, 50), (49, 9, 1), (50, 1, 0), (51, 1, 0), (u32::MAX, u16::MAX, 0), (0, 0, 0)] {
        let n = serve(&header(REQUEST, &M, offset, want), &M, &img, &mut out).unwrap();
        assert_eq!(n, HEADER_LEN + given);
        assert_eq!(out[16..18], (given as u16).to_le_bytes());
    }
    // never more than a block holds, and nothing where it does not fit
    let big = image(5_000);
    let r = header(REQUEST, &M, 0, u16::MAX);
    assert_eq!(serve(&r, &M, &big, &mut out), Some(HEADER_LEN + MAX_BLOCK));
    assert_eq!(serve(&r, &M, &big, &mut out[..HEADER_LEN + MAX_BLOCK - 1]), None);
    // what is no request is not answered
    let long = [&r[..], &[0]].concat();
    for d in [&r[..19], &long, &header(BLOCK, &M, 0, 1)] {
        assert_eq!(serve(d, &M, &img, &mut out), None);
    }
}

#[test]
fn a_set_up_that_cannot_work_is_refused() {
    let image = Image { length: 1, measurement: M };
    assert!(Fetch::new(Config { block: MAX_BLOCK as u16, tries: 1, ..CFG }, image).is_some());
    for (cfg, length) in [(Config { block: 0, ..CFG }, 1), (Config { block: MAX_BLOCK as u16 + 1, ..CFG }, 1), (Config { tries: 0, ..CFG }, 1), (CFG, 0)] {
        assert!(Fetch::new(cfg, Image { length, measurement: M }).is_none());
    }
}

/// A line that loses, repeats and holds back datagrams, and breaks. What arrives is the image
/// or nothing.
#[test]
fn over_a_bad_line_the_image_arrives_or_the_fetch_says_it_failed() {
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    let mut lot = move |n: u64| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x % n
    };
    let (mut whole, mut failed) = (0, 0);
    for run in 0..2_000u64 {
        let img = image(1 + lot(2_000) as usize);
        let (mut f, mut got, mut line, loss) = (fetch(img.len()), Vec::new(), Vec::<(u64, Vec<u8>)>::new(), run % 60);
        let mut now = 0;
        loop {
            now += 1 + lot(200);
            if lot(200) == 0 {
                f.link_down();
                line.clear();
            }
            match f.step(now) {
                Step::Ask(r) => {
                    for _ in 0..1 + (lot(10) == 0) as u32 {
                        if lot(100) >= loss {
                            line.push((now + lot(1_500), answer(&r, &img)));
                        }
                    }
                }
                Step::Failed => {
                    failed += 1;
                    break;
                }
                Step::Nothing => {}
            }
            let (due, later) = line.drain(..).partition(|(at, _)| *at <= now);
            line = later;
            for (_, d) in Vec::from_iter::<Vec<_>>(due) {
                if let Ok(b) = f.on_block(&d) {
                    assert_eq!(b.offset as usize, got.len());
                    got.extend_from_slice(b.bytes);
                }
            }
            assert!(img.starts_with(&got));
            if f.whole() {
                assert_eq!(got, img);
                whole += 1;
                break;
            }
        }
    }
    assert!(whole > 500 && failed > 100, "{whole} {failed}");
}
