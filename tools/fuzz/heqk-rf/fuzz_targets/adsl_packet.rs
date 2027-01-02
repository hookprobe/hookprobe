#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// The reader of the packets light aircraft broadcast near 868 MHz (os/rf/adsl-decoder). The checks are here and not in
// os/rf/rf-fuzz. What must hold:
//   - any bytes give an answer, the same with and without the length, and a place it gives is on the globe;
//   - a packet made here from any 20 bytes of data, scrambled as a sender does it, is read with its sender's address;
//   - with any one bit of it changed it is refused;
//   - under a key number set aside for encryption it is refused, whatever is in it.
use adsl_decoder::{check_sequence, read, read_network, Error, Message, Position};
use libfuzzer_sys::fuzz_target;

fn sound(bytes: &[u8]) {
    let Ok(packet) = read(bytes) else { return };
    assert_eq!(read_network(&bytes[1..=bytes[0] as usize]), Ok(packet));
    assert!(packet.version <= 1 && packet.sender.address < 1 << 24);
    if let Message::Traffic(t) = packet.message {
        if let Position::At(place) = t.position {
            assert!(place.is_on_globe());
        }
        // a place is handed on exactly if there is one and the sender gave it itself
        assert_eq!(packet.sighting(7).is_some(), matches!(t.position, Position::At(_)) && !packet.relayed);
    } else {
        assert!(packet.sighting(7).is_none());
    }
}

/// The published scrambling in the direction a sender runs it, under the published key of zeros.
fn scramble(data: &mut [u8; 20]) {
    let mut v: [u32; 5] = core::array::from_fn(|k| u32::from_le_bytes(data[4 * k..4 * k + 4].try_into().unwrap()));
    for round in 1..=6u32 {
        let sum = round.wrapping_mul(0x9E37_79B9);
        for p in 0..5 {
            let (z, y) = (v[(p + 4) % 5], v[(p + 1) % 5]);
            v[p] = v[p].wrapping_add(((z >> 5 ^ y << 2).wrapping_add(y >> 3 ^ z << 4)) ^ (sum ^ y).wrapping_add(z));
        }
    }
    v.iter().zip(data.chunks_mut(4)).for_each(|(w, c)| c.copy_from_slice(&w.to_le_bytes()));
}

fn packet(header: u8, data: &[u8; 20]) -> [u8; 25] {
    let mut out = [0; 25];
    (out[0], out[1]) = (24, header);
    out[2..22].copy_from_slice(data);
    let check = check_sequence(&out[1..22]);
    out[22..].copy_from_slice(&check.to_be_bytes()[1..]);
    out
}

fuzz_target!(|data: &[u8]| {
    sound(data);
    let Some((&[how, which], rest)) = data.split_first_chunk() else { return };
    let Some((plain, _)) = rest.split_first_chunk::<20>() else { return };
    let (version, open) = (how & 1, how & 2 != 0);
    let mut sent = *plain;
    // the second issue alone has a key number for "not scrambled"
    let key = if open && version == 1 { 3 } else { scramble(&mut sent); 0 };
    let whole = packet(version | key << 5, &sent);
    sound(&whole);
    let got = read(&whole).expect("a packet made as the document says");
    assert_eq!(got.version, version);
    assert_eq!(got.sender.address, u32::from_le_bytes(plain[1..5].try_into().unwrap()) >> 6 & 0xFF_FFFF);
    assert_eq!(got.sender.table, plain[1] & 0x3F);
    assert_eq!(got.relayed, plain[4] & 0x80 != 0);
    assert_eq!(matches!(got.message, Message::Traffic(_)), plain[0] == 2);
    let mut spoilt = whole;
    let bit = which as usize % 200;
    spoilt[bit / 8] ^= 1 << (bit % 8);
    assert!(read(&spoilt).is_err(), "bit {bit}");
    for key in [1, 2] {
        assert_eq!(read(&packet(version | key << 5, &sent)), Err(Error::Key(key)));
    }
});
