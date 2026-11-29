#![no_main]
// ARI D5 link_quality: the radio firmware's `sta_info` reply is untrusted. decode never panics on any input; it
// decodes only a version-4 reply of at least 200 bytes (as received and as stated) and then reads only that prefix.
use hal::stainfo as s;
use libfuzzer_sys::fuzz_target;
fuzz_target!(|d: &[u8]| {
    match s::decode(d) {
        Some(l) => {
            assert!(d.len() >= s::LEN_V4 && u16::from_le_bytes([d[0], d[1]]) == s::VER);
            assert_eq!(&l.ea[..], &d[16..22]);
            let _ = l.retry_pct();
        }
        None => {
            assert!(d.len() < s::LEN_V4 || u16::from_le_bytes([d[0], d[1]]) != s::VER || (u16::from_le_bytes([d[2], d[3]]) as usize) < s::LEN_V4);
        }
    }
});
