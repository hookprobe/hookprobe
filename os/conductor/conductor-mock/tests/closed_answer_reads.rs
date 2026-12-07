//! What the answer automaton lets a model write, the device's reader accepts.
//!
//! The engine decodes under `neuro_contract::Machine`: a token is allowed only if the automaton takes its
//! bytes. The harness then reads the finished answer with `conductor_core::json::parse` and ends the job as
//! REJECTED if it cannot. An answer the automaton completes and the reader refuses is a whole job lost to the
//! decoder's own choice. It happened in the kernel's `[P-join]` gate on 2026-12-07: the seeded test model wrote
//! bytes that are not UTF-8 inside the summary, which the automaton took (as llama.cpp's grammar does) and the
//! reader refused.
//!
//! This test walks the automaton with random bytes, many times, and reads every finished answer.

use conductor_core::buf::Buf;
use conductor_core::json::{self, ModelOutput};
use conductor_core::limits::MAX_SUMMARY;
use neuro_contract::{context_ids, Allowed, IdList, Machine};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// One finished answer: at each step a random byte among those the automaton allows. `high` prefers bytes
/// above 0x7f and backslashes where they are allowed, which is where the reader is strict.
fn walk(m0: Machine, rng: &mut Rng, high: bool) -> Vec<u8> {
    let mut m = m0;
    let mut out = Vec::new();
    while !m.accepting() {
        assert!(out.len() < 20_000, "the automaton does not end");
        let allowed: Vec<u8> = (0..=255u8).filter(|&b| m.accepts(&[b])).collect();
        assert!(!allowed.is_empty(), "a dead end after {:?}", String::from_utf8_lossy(&out));
        let pick = |v: &[u8], r: &mut Rng| v[(r.next() % v.len() as u64) as usize];
        let b = if m.in_free_text() {
            let close = allowed.contains(&b'"') && rng.next().is_multiple_of(24);
            let special: Vec<u8> = allowed.iter().copied().filter(|&b| b >= 0x80 || b == b'\\').collect();
            if close {
                b'"'
            } else if high && out.last() == Some(&b'\\') && allowed.contains(&b'u') && rng.next().is_multiple_of(2) {
                b'u'
            } else if high && !special.is_empty() && rng.next().is_multiple_of(2) {
                pick(&special, rng)
            } else {
                pick(&allowed, rng)
            }
        } else {
            pick(&allowed, rng)
        };
        assert!(m.feed(&[b]));
        out.push(b);
    }
    out
}

#[test]
fn every_answer_the_automaton_completes_is_one_the_reader_accepts() {
    let ctx = "F1 H1=192.168.50.220->R1=198.51.100.17:443 n=8 periodic=60s cv=0.00 novel det=behaviour_change[T1071,sev3,x]\nF2 H2=192.168.50.9 dns n=4\n";
    let (mut facts, mut ents) = (IdList::default(), IdList::default());
    context_ids(ctx.as_bytes(), &mut facts, &mut ents).unwrap();
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let (mut multi, mut escapes) = (0usize, 0usize);
    for i in 0..4000 {
        let a = walk(Machine::new(Allowed { facts: &facts, entities: &ents, closed: true }), &mut rng, i % 2 == 0);
        let mut summary: Buf<MAX_SUMMARY> = Buf::new();
        match json::parse(&a, &facts, &ents, &mut summary) {
            Ok(ModelOutput::Answer(_)) => {}
            Ok(ModelOutput::Tool(_)) => panic!("an answer read as a tool call: {}", String::from_utf8_lossy(&a)),
            Err(e) => panic!("the reader refuses ({e:?}) what the automaton completed: {:?}", String::from_utf8_lossy(&a)),
        }
        assert!(conductor_core::job::inert_text(summary.as_slice()));
        multi += usize::from(summary.as_slice().iter().any(|&b| b >= 0x80));
        escapes += usize::from(a.windows(2).any(|w| w == b"\\u"));
    }
    // The walk really went where the reader is strict.
    assert!(multi > 1000 && escapes > 300, "{multi} answers with multi-byte text, {escapes} with u-escapes");
}

/// The cases by name: what llama.cpp's grammar takes and the reader refuses is not written.
#[test]
fn the_automaton_writes_no_text_the_reader_refuses() {
    let (facts, ents) = (IdList::default(), IdList::default());
    let open = |s: &[u8]| {
        let mut m = Machine::new(Allowed { facts: &facts, entities: &ents, closed: true });
        assert!(m.feed(br#"{"verdict":"benign","severity":"info","summary":""#));
        m.feed(s)
    };
    for ok in [&b"plain"[..], "é ✓ 日本 😀".as_bytes(), br"a\nb", br#"\"q\" \\"#, br"\u00e9\u000a\u2713\uffff", b"\xf4\x8f\xbf\xbf"] {
        assert!(open(ok), "refused: {:?}", String::from_utf8_lossy(ok));
    }
    let refused: [&[u8]; 22] = [
        b"\x80",             // a continuation byte first
        b"\xc3\x28",         // a lead byte and no continuation
        b"\xc0\xaf",         // overlong
        b"\xc1\xbf",         // overlong
        b"\xe0\x80\xaf",     // overlong
        b"\xf0\x80\x80\x80", // overlong
        b"\xed\xa0\x80",     // a surrogate
        b"\xf4\x90\x80\x80", // above U+10FFFF
        b"\xf5\x80\x80\x80", // no such lead byte
        b"\xff",
        b"\xc2\x85",     // a C1 control
        b"\xe2\x80\xae", // right-to-left override
        b"\xe2\x80\x8f", // right-to-left mark
        b"\xe2\x81\xa6", // an isolate
        br"\t",
        br"\r",
        br"\b",
        br"\f",
        br"\u0000",
        br"\u001b",
        br"\u202e",
        br"\ud83d",
    ];
    for bad in refused {
        assert!(!open(bad), "written: {bad:?}");
    }
    assert!(!open(br"\u0085") && !open(br"\u007f") && !open(br"\u200e") && !open(br"\udc00") && !open(br"\u2067"));
}
