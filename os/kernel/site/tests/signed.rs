// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The way of a signed package to the visitors, with a stand-in for the two signatures: the digest itself, written twice.
use heqk_site::signed::{begins, place, Bad, Proof, ED25519, FIRST, PLACE, SLHDSA};
use heqk_site::{Refusal, Site};
use sha2::{Digest, Sha256};

const GENERATION: u64 = 7;

/// Two pages, by hand from the table in the crate's description.
fn package() -> Vec<u8> {
    let pages: [(&str, Vec<u8>); 2] = [("/404.html", b"not here".to_vec()), ("/index.html", (0..3000u32).map(|i| (i * 7) as u8).collect())];
    let (mut table, mut text, mut all) = (vec![], vec![], vec![]);
    for (path, body) in &pages {
        table.extend((text.len() as u32).to_le_bytes());
        table.extend((path.len() as u16).to_le_bytes());
        text.extend(path.as_bytes());
        table.extend([0, 0, 1, 0, 0, 0]);
        table.extend((all.len() as u32).to_le_bytes());
        table.extend((body.len() as u32).to_le_bytes());
        all.extend(body);
        table.extend([0; 12]);
        table.extend(Sha256::digest(body));
    }
    let mut p = b"HQSITE1\0".to_vec();
    p.extend(GENERATION.to_le_bytes());
    p.extend(((64 + table.len() + text.len() + all.len()) as u64).to_le_bytes());
    p.extend(2u32.to_le_bytes());
    p.extend((text.len() as u32).to_le_bytes());
    p.extend([0; 32]);
    [p, table, text, all].concat()
}

fn stand_in(digest: &[u8; 32]) -> ([u8; ED25519], [u8; SLHDSA]) {
    (std::array::from_fn(|i| digest[i % 32]), std::array::from_fn(|i| digest[i % 32] ^ 1))
}

fn signed(package: &[u8]) -> Vec<u8> {
    let front = heqk_site::front(package).unwrap();
    let (ed, slh) = stand_in(&Site::open(&package[..front]).unwrap().digest());
    [&place(&ed, &slh)[..], package].concat()
}

fn good(digest: &[u8; 32], ed: &[u8; ED25519], slh: &[u8; SLHDSA]) -> bool {
    (*ed, *slh) == stand_in(digest)
}

/// Everything, in pieces of `n` bytes. How many pages it has.
fn whole(file: &[u8], n: usize) -> Result<usize, Bad> {
    let first = begins(file.get(..FIRST).ok_or(Bad::Shape)?).ok_or(Bad::Shape)?;
    let mut p = Proof::begin(file.get(..first).ok_or(Bad::Shape)?, file.len() as u64, GENERATION, good)?;
    for piece in file[first..].chunks(n) {
        p.feed(piece)?;
    }
    p.done().map(|s| s.len())
}

#[test]
fn a_signed_package_goes_through_in_pieces_of_any_size() {
    let file = signed(&package());
    for n in [1, 7, 512, 4096, 1 << 20] {
        assert_eq!(whole(&file, n), Ok(2), "{n}");
    }
}

#[test]
fn no_flipped_bit_gets_through() {
    let file = signed(&package());
    for at in 0..file.len() {
        let mut f = file.clone();
        f[at] ^= 1 << (at % 8);
        assert!(whole(&f, 4096).is_err(), "byte {at}");
    }
}

#[test]
fn each_signature_has_to_be_right() {
    let file = signed(&package());
    for at in [8, 8 + ED25519 - 1, 8 + ED25519, 8 + ED25519 + SLHDSA - 1] {
        let mut f = file.clone();
        f[at] ^= 1;
        assert_eq!(whole(&f, 4096), Err(Bad::Signature), "byte {at}");
    }
    let mut f = file;
    f[8 + ED25519 + SLHDSA] = 1;
    assert_eq!(whole(&f, 4096), Err(Bad::Shape), "a byte behind the signatures");
}

#[test]
fn the_signature_of_another_package_does_not_fit() {
    let (one, mut two) = (signed(&package()), package());
    two[8] += 1; // its generation
    let mixed = [&one[..PLACE], &two[..]].concat();
    let first = begins(&mixed).unwrap();
    assert_eq!(Proof::begin(&mixed[..first], mixed.len() as u64, GENERATION + 1, good).err(), Some(Bad::Signature));
}

#[test]
fn nothing_is_asked_of_the_key_for_what_is_wrong_anyway() {
    let file = signed(&package());
    let first = begins(&file).unwrap();
    let never = |_: &[u8; 32], _: &[u8; ED25519], _: &[u8; SLHDSA]| -> bool { panic!("asked") };
    let len = file.len() as u64;
    assert_eq!(Proof::begin(&file[..first], len, GENERATION + 1, never).err(), Some(Bad::Generation));
    assert_eq!(Proof::begin(&file[..first], len - 1, GENERATION, never).err(), Some(Bad::Shape));
    assert_eq!(Proof::begin(&file[..first - 1], len, GENERATION, never).err(), Some(Bad::Front(Refusal::Shape)));
    assert_eq!(Proof::begin(&file[..PLACE - 1], len, GENERATION, never).err(), Some(Bad::Shape));
}

#[test]
fn a_page_too_few_or_a_byte_too_many() {
    let file = signed(&package());
    let first = begins(&file).unwrap();
    let begin = || Proof::begin(&file[..first], file.len() as u64, GENERATION, good).unwrap();
    assert_eq!(begin().done().err(), Some(Bad::Pages), "nothing came");
    let mut p = begin();
    p.feed(&file[first..file.len() - 1]).unwrap();
    assert_eq!(p.done().err(), Some(Bad::Pages), "one byte is missing");
    let mut p = begin();
    p.feed(&file[first..]).unwrap();
    assert_eq!(p.feed(&[0]), Err(Bad::Pages), "one more");
}
