#![no_main]
// ADR 0089 D7 / KN-7: a client's QUIC Initials (hal::quicinit) into the TLS ClientHello parser (tlshello, JA4 'q').
// Byte 0 even: the rest is up to three datagrams (two length bytes before each) fed to one Assembler; byte 0 odd: the
// rest is opened-Initial frames fed straight to the frame walker (a mutated ciphertext almost never passes the tag).
use hal::quicinit::{Assembler, Feed};
use heqk_kernel_fuzz::tlshello::quic_client_hello;
use libfuzzer_sys::fuzz_target;
static mut A: Assembler = Assembler::new();
fuzz_target!(|data: &[u8]| {
    let Some((&mode, mut rest)) = data.split_first() else { return };
    let a = unsafe { &mut *core::ptr::addr_of_mut!(A) };
    a.reset();
    let mut last = Feed::NotInitial;
    if mode & 1 == 1 {
        for chunk in rest.chunks(512) {
            last = a.fuzz_frames(chunk);
        }
    } else {
        for _ in 0..3 {
            if rest.len() < 2 {
                break;
            }
            let n = (u16::from_be_bytes([rest[0], rest[1]]) as usize).min(rest.len() - 2);
            last = a.feed(&rest[2..2 + n]);
            rest = &rest[2 + n..];
        }
    }
    if last == Feed::Complete {
        let rec = a.record().expect("Complete means a record");
        assert_eq!(rec[0], 22);
        assert_eq!(u16::from_be_bytes([rec[3], rec[4]]) as usize + 5, rec.len());
        if let Some(h) = quic_client_hello(rec) {
            assert_eq!(h.ja4[0], b'q');
            assert!((h.sni_len as usize) <= h.sni.len());
        }
    }
});
