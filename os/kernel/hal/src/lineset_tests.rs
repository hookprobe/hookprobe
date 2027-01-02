// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
extern crate std;
use super::*;
use crate::appline::Told;
use std::{format, string::String, vec, vec::Vec};

const PASSWORD: &[u8] = b"correct horse";

fn der(n: usize) -> Vec<u8> {
    let mut d = vec![0x30, 0x82, (n >> 8) as u8, n as u8];
    d.resize(4 + n, 7);
    d
}
fn good(authority: &[u8]) -> Setting<'_> {
    Setting { ip: [10, 0, 0, 5], port: 3306, given: Given { name: "MySQL_Endpoint_Server", user: "connector", password: PASSWORD, authority } }
}
fn written(s: &Setting) -> Vec<u8> {
    let mut b = [0; MAX];
    let n = s.write(&mut b).unwrap();
    b[..n].to_vec()
}

/// A certificate as text, as `openssl x509` writes it: lines of `width` letters.
fn text(der: &[u8], width: usize, end: &str) -> String {
    const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut letters = Vec::new();
    for three in der.chunks(3) {
        let v = three.iter().fold(0u32, |v, b| v << 8 | u32::from(*b)) << (8 * (3 - three.len()));
        for i in 0..4 {
            letters.push(if i <= three.len() { LETTERS[(v >> (18 - 6 * i) & 63) as usize] } else { b'=' });
        }
    }
    let lines: Vec<&str> = letters.chunks(width).map(|l| core::str::from_utf8(l).unwrap()).collect();
    format!("-----BEGIN CERTIFICATE-----{end}{}{end}-----END CERTIFICATE-----{end}", lines.join(end))
}

/// The same numbers every time.
struct Dice(u64);
impl Dice {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

#[test]
fn it_comes_back_and_the_program_gets_all_but_the_address() {
    for n in [256, 797, MAX_AUTHORITY - 4] {
        let d = der(n);
        let s = good(&d);
        let mut b = [0; MAX];
        s.right(&[]).unwrap();
        let n = s.write(&mut b).unwrap();
        assert!(Setting::read(&b[..n], &[]) == Some(s));
        assert!(Given::read(for_program(&b[..n])) == Some(s.given));
        assert!(!for_program(&b[..n]).windows(4).any(|w| w == s.ip));
        // one byte less, one more, another form: nobody's setting
        assert!(Setting::read(&b[..n - 1], &[]).is_none() && Setting::read(&b[..n + 1], &[]).is_none());
        b[0] = 2;
        assert!(Setting::read(&b[..n], &[]).is_none());
    }
    assert!(Setting::read(&[], &[]).is_none() && Given::read(&[0; 5]).is_none() && for_program(&[1; 3]).is_empty());
}

#[test]
fn the_longest_of_everything_fits_with_the_opening() {
    let (name, user, d) = ("n".repeat(MAX_NAME), "u".repeat(MAX_USER), der(MAX_AUTHORITY - 4));
    let s = Setting { ip: [10, 0, 0, 5], port: 1, given: Given { name: &name, user: &user, password: &[b'p'; MAX_PASSWORD], authority: &d } };
    let mut b = [0; MAX];
    s.right(&[]).unwrap();
    let n = s.write(&mut b).unwrap();
    assert!(Setting::read(&b[..n], &[]) == Some(s));
    assert!(Told::Opened { random: &[1; 32], setting: for_program(&b[..n]) }.write(1, &mut [0; 1 + 8 + 32 + MAX_SETTING]).is_some());
}

#[test]
fn what_is_wrong_is_named() {
    let d = der(800);
    let g = good(&d);
    let with = |f: fn(&mut Setting)| {
        let mut s = g;
        f(&mut s);
        s.right(&[[10, 0, 0, 9]]).err()
    };
    assert_eq!(with(|_| ()), None);
    for f in [(|s| s.port = 0) as fn(&mut Setting), |s| s.ip = [10, 0, 0, 9], |s| s.ip = [127, 0, 0, 1], |s| s.ip = [169, 254, 169, 254]] {
        assert_eq!(with(f), Some(Wrong::Address));
    }
    for f in [(|s| s.given.name = "") as fn(&mut Setting), |s| s.given.name = " a", |s| s.given.name = "a ", |s| s.given.name = "a\nb", |s| s.given.name = "a<b", |s| s.given.name = "ä"] {
        assert_eq!(with(f), Some(Wrong::Name));
    }
    for f in [(|s| s.given.user = "") as fn(&mut Setting), |s| s.given.user = "a b", |s| s.given.user = "a\0", |s| s.given.user = "a'b"] {
        assert_eq!(with(f), Some(Wrong::User));
    }
    for f in [
        (|s| s.given.password = b"eleven char") as fn(&mut Setting),
        |s| s.given.password = b"with a zero\0byte",
        |s| s.given.password = b"with a line\nend",
        |s| s.given.password = b"with a delete \x7f",
        |s| s.given.password = "with a hidden \u{85} one".as_bytes(),
        |s| s.given.password = b"not text \xff\xfe at all",
        |s| s.given.password = b"cut in a letter \xc3",
        |s| s.given.password = &[b'x'; MAX_PASSWORD + 1],
    ] {
        assert_eq!(with(f), Some(Wrong::Password));
    }
    // letters of other languages are letters; each counts as the bytes it takes
    assert_eq!(with(|s| s.given.password = "parolă cu ș și ț".as_bytes()), None);
    assert_eq!(with(|s| s.given.password = "ăăăăăă".as_bytes()), None);
    assert_eq!(with(|s| s.given.password = "ăăăăă".as_bytes()), Some(Wrong::Password));
    for f in [
        (|s| s.given.authority = b"") as fn(&mut Setting),
        |s| s.given.authority = &[0x30, 0x82, 0, 2, 1],
        |s| s.given.authority = &[0x30, 0x82, 0, 2, 1, 1, 1],
        // a length that DER writes in one byte
        |s| s.given.authority = &[0x30, 0x82, 0, 2, 1, 1],
        |s| s.given.authority = b"-----BEGIN CERTIFICATE-----",
    ] {
        assert_eq!(with(f), Some(Wrong::Authority));
    }
    let long = [&"n".repeat(MAX_NAME + 1)[..], &"u".repeat(MAX_USER + 1)].map(String::from);
    let (d2, short) = (der(MAX_AUTHORITY - 3), der(255));
    for (s, want) in [
        (Setting { given: Given { name: &long[0], ..g.given }, ..g }, Wrong::Name),
        (Setting { given: Given { user: &long[1], ..g.given }, ..g }, Wrong::User),
        (Setting { given: Given { authority: &d2, ..g.given }, ..g }, Wrong::Authority),
        (Setting { given: Given { authority: &short, ..g.given }, ..g }, Wrong::Authority),
    ] {
        assert_eq!(s.right(&[]), Err(want));
        assert!(!want.why().is_empty());
    }
}

/// The machine got the address of the database: what was kept is not used.
#[test]
fn a_kept_setting_is_looked_at_again() {
    let d = der(800);
    let b = written(&good(&d));
    assert!(Setting::read(&b, &[]).is_some() && Setting::read(&b, &[[10, 0, 0, 5]]).is_none());
}

#[test]
fn addresses() {
    assert_eq!(address("10.0.0.5:3306"), Some(([10, 0, 0, 5], 3306)));
    assert_eq!(address("255.0.10.1:65535"), Some(([255, 0, 10, 1], 65535)));
    for t in ["", ":", "10.0.0.5", "10.0.0.5:", "10.0.0:3306", "10.0.0.5.6:3306", "10.0.0.256:1", "10.0.0.5:65536", "10.0.0.05:1", "10.0.0.5:0306", "+1.0.0.5:1", "10.0.0.5:+1", "10.0.0.5:1:2", " 10.0.0.5:1", "db.example:3306", "0x0a.0.0.5:1", "10.0.0.5:99999999999", "10.0.0.5:3306 ", "10..0.5:1", "１０.0.0.5:1"] {
        assert_eq!(address(t), None, "{t}");
    }
}

#[test]
fn the_authority_as_the_owner_pastes_it() {
    let mut out = [0; MAX_AUTHORITY];
    // every rest of three bytes, every way to break the lines, and room around it
    for n in [256, 257, 258, 797, MAX_AUTHORITY - 4] {
        let d = der(n);
        for (width, end) in [(64, "\n"), (64, "\r\n"), (76, "\n"), (4000, "\n"), (1, "\n")] {
            let t = text(&d, width, end);
            assert_eq!(authority(&t, &mut out).map(|n| &out[..n]), Some(&d[..]), "{n} {width}");
            assert_eq!(authority(&format!(" \r\n\t{t}\n\n "), &mut out).map(|n| &out[..n]), Some(&d[..]));
        }
    }
    let d = der(300);
    let t = text(&d, 64, "\n");
    let body = |change: &dyn Fn(&str) -> String| {
        let inside = t.strip_prefix("-----BEGIN CERTIFICATE-----\n").unwrap().strip_suffix("\n-----END CERTIFICATE-----\n").unwrap();
        format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", change(inside))
    };
    assert!(authority(&body(&|i| i.into()), &mut out).is_some());
    let wrong: Vec<(&str, String)> = vec![
        ("nothing", String::new()),
        ("no lines", t.replace("-----", "")),
        ("no end", t.replace("-----END CERTIFICATE-----", "")),
        ("no beginning", t.replace("-----BEGIN CERTIFICATE-----", "")),
        ("two of them", format!("{t}{t}")),
        ("words in front", format!("my authority:\n{t}")),
        ("words behind", format!("{t}thank you")),
        ("a key", t.replace("CERTIFICATE", "PRIVATE KEY")),
        ("a request", t.replace("CERTIFICATE", "CERTIFICATE REQUEST")),
        ("nothing inside", body(&|_| String::new())),
        ("a letter that is none", body(&|i| i.replacen('A', "!", 1))),
        ("the other alphabet", body(&|i| i.replacen('M', "_", 1))),
        ("a letter too few", body(&|i| i[1..].into())),
        ("filled up in the middle", body(&|i| format!("AA=={i}"))),
        ("filled up twice", body(&|i| format!("{i}===="))),
        ("a group of nothing", body(&|_| "====".into())),
        ("one letter in the last group", body(&|i| format!("{i}A==="))),
        ("a letter behind the filling", body(&|i| format!("{i}AA=A"))),
        // 300 + 4 bytes end in one byte and two places filled up: its four lowest bits belong to nothing
        ("bits that belong to nothing", body(&|i| i.replace("Bw==", "Bx=="))),
        ("too long", text(&der(MAX_AUTHORITY - 3), 64, "\n")),
        ("a zero byte", t.replace('\n', "\0")),
    ];
    for (what, t) in &wrong {
        assert_eq!(authority(t, &mut out), None, "{what}");
    }
    // the text is changed where it says so: the plain one ends in the letters that the case above changes
    assert!(t.contains("Bw==") && wrong.iter().all(|(_, w)| *w != t));
}

/// Made with `openssl req -x509 -newkey rsa:2048`; its key was never kept. `openssl x509 -outform der` gives 819 bytes with this
/// SHA-256.
const REAL: &str = "-----BEGIN CERTIFICATE-----\n\
MIIDLzCCAhegAwIBAgIUaI1Ei2uckWxwvHu2AuaGFPa/340wDQYJKoZIhvcNAQEL\n\
BQAwJjEkMCIGA1UEAwwbaGVxayBsaW5lc2V0IHRlc3QgYXV0aG9yaXR5MCAXDTI3\n\
MDEwMjEzMjY1OFoYDzIxMjYxMjA5MTMyNjU4WjAmMSQwIgYDVQQDDBtoZXFrIGxp\n\
bmVzZXQgdGVzdCBhdXRob3JpdHkwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEK\n\
AoIBAQDEreSxaDnSG8TWO+39M5zqcxtc6mbgNGrWIw8pIGT1kNRb2NdOkj9Qcr1p\n\
e3QNkOOefTpj3EKFI7prqHjbrblWKTh7rs1Cnd+dpLDsn/NKcNhUdjvvrlsC2H1c\n\
6moWoOSq0zj5qkxt/FDjZfTwexJc8pkUWlpzV1Zbz2GPDPkUqrdJs5xRnWaBHEn/\n\
LBxPIuBrsUFM5B51vrTqACkLVZJVVPYQ6YxwgTfOYrcn5G7Mb7EYWRE0RftpCXbu\n\
PHf+otmeAsJNLuJdwgTSsgFxSayMYVEEpH+LUoHtnPOtzvGABencjqIYn2BOTveU\n\
tvO8qlj8+gh5Zh2xVtEPopGKTYbRAgMBAAGjUzBRMB0GA1UdDgQWBBSoob8TGYNh\n\
n770Mx88O/dXM0F6SzAfBgNVHSMEGDAWgBSoob8TGYNhn770Mx88O/dXM0F6SzAP\n\
BgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQBR8LejgINCYbz1uBB1\n\
0gxcD6Yi1J56gh8SJLuKbBBOplXaOTcqUScfES+Wx3zJIm+wVsPRuZIki7fFVK3g\n\
45m2SWPPgY3bEfvCLce/CTrWwSNv4NTmOXqnjdjaNDAzadxkfXYWo+5sQA3OkyYF\n\
b/f09+G1t0SXi9/EPdqkqy1KZhWjS0eTYTyvUM7THpQf1YjHj5BA/AQDCj7TpjTw\n\
h0McMR7cqIJTuRz9Fn+Qd0mRn1fi/Gyrk9Ku1fZic9A7DH1/6DmI5aGyPmkXqH5a\n\
vWojnlE34OWzVEPPgCaqJTh95n4NHV0gnDOyvN+YPCTFaH5vouh2VSgrUNyYjYGg\n\
zHsV\n\
-----END CERTIFICATE-----\n\
";
const REAL_SUM: [u8; 32] = [0x30, 0x60, 0x4c, 0x1f, 0xc4, 0x0e, 0xce, 0x9d, 0x38, 0x65, 0x51, 0x88, 0xb8, 0x12, 0x1a, 0xb4, 0x01, 0xd3, 0x24, 0x84, 0x23, 0x5d, 0x7a, 0x93, 0xf3, 0xba, 0x65, 0x3b, 0xdf, 0xd8, 0x8f, 0x42];

#[test]
fn a_certificate_from_openssl() {
    let mut out = [0; MAX_AUTHORITY];
    for t in [String::from(REAL), REAL.replace('\n', "\r\n"), REAL.replace('\n', "")] {
        let n = authority(&t, &mut out).unwrap();
        assert_eq!((n, boot_abi::sha256::digest(&out[..n])), (819, REAL_SUM));
    }
    let n = authority(REAL, &mut out).unwrap();
    // written again the way openssl writes it, it is the same text
    assert_eq!(text(&out[..n], 64, "\n"), REAL);
    let form = Form { address: "10.0.0.5:3306", name: "heqk lineset test authority", user: "connector", password: "correct horse", authority: REAL };
    let mut room = [0; MAX_AUTHORITY];
    let s = Setting::entered(&form, &mut room, &[]).unwrap();
    let mut k = Kept::new();
    k.keep(&s, &[]).unwrap();
    assert_eq!(boot_abi::sha256::digest(Given::read(k.for_program()).unwrap().authority), REAL_SUM);
}

#[test]
fn from_the_page() {
    let d = der(797);
    let t = text(&d, 64, "\r\n");
    let form = Form { address: "10.0.0.5:3306", name: "MySQL_Endpoint_Server", user: "connector", password: "correct horse", authority: &t };
    let mut room = [0; MAX_AUTHORITY];
    let s = Setting::entered(&form, &mut room, &[[10, 0, 0, 9]]).unwrap();
    assert!(s == good(&d));

    let wrong = |f: fn(&mut Form)| {
        let mut form = form;
        f(&mut form);
        Setting::entered(&form, &mut [0; MAX_AUTHORITY], &[[10, 0, 0, 9]]).err()
    };
    assert_eq!(wrong(|f| f.address = "db.example:3306"), Some(Wrong::Address));
    assert_eq!(wrong(|f| f.address = "10.0.0.9:3306"), Some(Wrong::Address));
    assert_eq!(wrong(|f| f.name = ""), Some(Wrong::Name));
    assert_eq!(wrong(|f| f.user = "root'--"), Some(Wrong::User));
    assert_eq!(wrong(|f| f.password = "short"), Some(Wrong::Password));
    assert_eq!(wrong(|f| f.authority = "-----BEGIN CERTIFICATE-----"), Some(Wrong::Authority));
    assert_eq!(wrong(|f| f.authority = ""), Some(Wrong::Authority));
    // the first one in the order of the page
    assert_eq!(wrong(|f| (f.authority, f.password) = ("", "short")), Some(Wrong::Password));
    assert_eq!(wrong(|f| (f.authority, f.name, f.address) = ("", "", "")), Some(Wrong::Address));
    assert_eq!(wrong(|f| (f.password, f.user) = ("short", "")), Some(Wrong::User));
}

#[test]
fn nothing_shows_the_password() {
    let d = der(797);
    let s = good(&d);
    let secret = core::str::from_utf8(PASSWORD).unwrap();
    for shown in [format!("{s:?}"), format!("{:?}", s.given), format!("{:#?}", Some(s))] {
        assert!(shown.contains("connector") && shown.contains("13 bytes") && !shown.contains(secret) && !shown.contains("horse"), "{shown}");
        // nor as numbers
        assert!(!shown.contains("99, 111, 114, 114"), "{shown}");
    }
    for w in [Wrong::Address, Wrong::Name, Wrong::User, Wrong::Password, Wrong::Authority] {
        assert!(!w.why().is_empty() && !format!("{w:?}").contains(secret));
    }
}

#[test]
fn what_is_kept_is_wiped() {
    let d = der(797);
    let s = good(&d);
    let mut k = Kept::new();
    assert!(k.is_empty() && k.bytes().is_empty() && k.for_program().is_empty() && k.setting(&[]).is_none());

    k.keep(&s, &[]).unwrap();
    assert!(k.bytes() == written(&s) && k.setting(&[]) == Some(s) && Given::read(k.for_program()) == Some(s.given));
    assert!(k.b.windows(PASSWORD.len()).any(|w| w == PASSWORD));
    // the machine has the database's address today
    assert!(k.setting(&[[10, 0, 0, 5]]).is_none());

    // one that may not be kept changes nothing, and nothing of it stays
    for (other, why) in [
        (Setting { port: 0, given: Given { password: b"another password", ..s.given }, ..s }, Wrong::Address),
        (Setting { given: Given { password: b"another\npassword", ..s.given }, ..s }, Wrong::Password),
    ] {
        assert_eq!(k.keep(&other, &[]), Err(why));
        assert!(k.setting(&[]) == Some(s) && !k.b.windows(7).any(|w| w == b"another"));
    }
    // one that may replaces it whole
    let other = Setting { ip: [10, 0, 0, 6], given: Given { password: b"another password", ..s.given }, ..s };
    k.keep(&other, &[]).unwrap();
    assert!(k.setting(&[]) == Some(other) && !k.b.windows(PASSWORD.len()).any(|w| w == PASSWORD));

    // from the disk
    let kept = written(&s);
    assert!(k.load(&kept) && k.setting(&[]) == Some(s));
    assert!(!k.load(&[1; MAX + 1]) && k.is_empty() && k.b.iter().all(|b| *b == 0));
    assert!(k.load(&[1; MAX]) && k.setting(&[]).is_none());
    assert!(k.load(&kept));
    k.clear();
    assert!(k.is_empty() && k.bytes().is_empty() && k.b.iter().all(|b| *b == 0));

    // a shorter one after a longer one leaves nothing of the longer one behind
    let (long, short) = (der(MAX_AUTHORITY - 4), der(256));
    k.keep(&good(&long), &[]).unwrap();
    k.keep(&good(&short), &[]).unwrap();
    assert!(k.b[k.n..].iter().all(|b| *b == 0));
}

/// A setting that `right` would not let through is written as far as its lengths can say, or not at all. It never panics, and
/// what it wrote is nobody's setting.
#[test]
fn writing_one_that_is_wrong() {
    let d = der(797);
    let g = good(&d);
    let (long, mut b) = ("x".repeat(256), [0; MAX]);
    assert_eq!(Setting { given: Given { name: &long, ..g.given }, ..g }.write(&mut b), None);
    assert_eq!(Setting { given: Given { user: &long, ..g.given }, ..g }.write(&mut b), None);
    assert_eq!(Setting { given: Given { password: long.as_bytes(), ..g.given }, ..g }.write(&mut b), None);
    assert_eq!(Setting { given: Given { authority: &vec![0; 65536], ..g.given }, ..g }.write(&mut b), None);
    // every length can say it, and together they are too long for the room
    let (name, authority) = ("x".repeat(255), vec![0; MAX]);
    assert_eq!(Setting { given: Given { name: &name, authority: &authority, ..g.given }, ..g }.write(&mut b), None);
    let n = Setting { given: Given { name: &name, ..g.given }, ..g }.write(&mut b).unwrap();
    assert!(Setting::read(&b[..n], &[]).is_none());
}

/// Anything longer, shorter, cut off or changed is nobody's setting, or it is one that is right and is written the same way again.
#[test]
fn every_cut_and_every_change() {
    let d = der(797);
    let s = good(&d);
    let b = written(&s);
    let same = |b: &[u8]| match Setting::read(b, &[]) {
        None => false,
        Some(got) => {
            assert!(got.right(&[]).is_ok() && written(&got) == b && Given::read(for_program(b)) == Some(got.given));
            true
        }
    };
    assert!(same(&b));
    for cut in 0..b.len() {
        assert!(!same(&b[..cut]), "cut at {cut}");
        assert!(Given::read(for_program(&b[..cut])).is_none(), "cut at {cut}");
    }
    let mut longer = b.clone();
    for _ in 0..40 {
        longer.push(0);
        assert!(!same(&longer));
    }
    // every byte with every bit turned round: whatever is still a setting is another one, written the one way there is
    let (mut still, mut changed) = (0, b.clone());
    for at in 0..b.len() {
        for bit in 0..8 {
            changed[at] ^= 1 << bit;
            if same(&changed) {
                still += 1;
                assert!(Setting::read(&changed, &[]) != Some(s));
            }
            changed[at] ^= 1 << bit;
        }
    }
    // the lengths and the form never survive it; an address, a letter or a byte of the authority may
    assert!(still > 0 && still < b.len() * 8);
    for at in [0, 7, 8, 9, 10, 11] {
        for bit in 0..8 {
            changed[at] ^= 1 << bit;
            assert!(!same(&changed), "byte {at}, bit {bit}");
            changed[at] ^= 1 << bit;
        }
    }
}

#[test]
fn random_bytes() {
    let mut dice = Dice(0x9e37_79b9_7f4a_7c15);
    let d = der(300);
    let good = written(&good(&d));
    let (mut settings, mut texts, mut out) = (0u32, 0u32, [0; MAX_AUTHORITY]);
    // `LINESET_ROUNDS=200000000` for a long run: the numbers go on where the short run ends
    let rounds = std::env::var("LINESET_ROUNDS").ok().and_then(|r| r.parse().ok()).unwrap_or(300_000u64);
    for round in 0..rounds {
        // random bytes; random bytes behind a head that could be one; a good one with a few bytes changed or cut
        let mut b: Vec<u8> = match round % 3 {
            0 => (0..dice.below(80)).map(|_| dice.next() as u8).collect(),
            1 => {
                let (name, user, password, authority) = (dice.below(6), dice.below(6), 12 + dice.below(4), dice.below(300));
                let mut b = vec![1, dice.next() as u8, dice.next() as u8, 0, 5, dice.next() as u8, 1, name as u8, user as u8, password as u8, authority as u8, (authority >> 8) as u8];
                b.extend((0..name + user + password).map(|_| b'a' + (dice.next() % 26) as u8));
                b.extend([0x30, 0x82, (authority.saturating_sub(4) >> 8) as u8, authority.saturating_sub(4) as u8]);
                b.extend((0..authority.saturating_sub(4)).map(|_| dice.next() as u8));
                b
            }
            _ => {
                let mut b = good.clone();
                for _ in 0..dice.below(4) {
                    let at = dice.below(b.len());
                    b[at] = dice.next() as u8;
                }
                b.truncate(b.len() - dice.below(3) * dice.below(2));
                b
            }
        };
        let own = [[10, 0, 0, dice.next() as u8]];
        if let Some(s) = Setting::read(&b, &own) {
            settings += 1;
            assert!(s.right(&own).is_ok() && written(&s) == b && !own.contains(&s.ip));
            let mut k = Kept::new();
            assert!(k.load(&b) && k.setting(&own) == Some(s) && k.keep(&s, &own).is_ok() && k.bytes() == b);
        }
        assert_eq!(Given::read(for_program(&b)).is_some(), Given::read(b.get(7..).unwrap_or(&[])).is_some());
        let _ = format!("{:?}", Setting::read(&b, &[]));

        // the same bytes as text, where they are text, and text made of the letters that count
        const LETTERS: &[u8] = b"0123456789.:+- \n=/AZaz-BEGIN CERTIFICATE";
        b.iter_mut().for_each(|c| *c = LETTERS[usize::from(*c) % LETTERS.len()]);
        let t = core::str::from_utf8(&b).unwrap();
        if let Some((ip, port)) = address(t) {
            texts += 1;
            assert_eq!(format!("{}.{}.{}.{}:{port}", ip[0], ip[1], ip[2], ip[3]), t);
        }
        let _ = authority(t, &mut out);
        let _ = authority(&format!("-----BEGIN CERTIFICATE-----{t}-----END CERTIFICATE-----"), &mut out);
        let form = Form { address: t, name: t, user: t, password: t, authority: t };
        assert!(Setting::entered(&form, &mut out, &own).is_err());
    }
    // the test did reach the inside: some of what it made was a setting
    assert!(settings > 1000, "{settings} settings, {texts} addresses");
}

/// A disk that takes so many more writes, and then none.
struct Disk {
    s: Vec<[u8; 512]>,
    left: usize,
    dead: bool,
}
impl Disk {
    fn new() -> Disk {
        Disk { s: vec![[0; 512]; crate::idnotes::SECTORS as usize], left: usize::MAX, dead: false }
    }
    fn has(&self, what: &[u8]) -> bool {
        self.s[..64].concat().windows(what.len()).any(|w| w == what)
    }
}
impl BlockDev for Disk {
    fn block_count(&self) -> u64 {
        self.s.len() as u64
    }
    fn read_block(&self, lba: u64, buf: &mut [u8; 512]) -> Result<(), BlockErr> {
        if self.dead {
            return Err(BlockErr::Io);
        }
        *buf = self.s[lba as usize];
        Ok(())
    }
    fn write_block(&mut self, lba: u64, buf: &[u8; 512]) -> Result<(), BlockErr> {
        self.left = self.left.checked_sub(1).ok_or(BlockErr::Io)?;
        self.s[lba as usize] = *buf;
        Ok(())
    }
    fn flush(&mut self) -> Result<(), BlockErr> {
        Ok(())
    }
}
/// It hides nothing, so that a password that was left behind is found.
struct Open;
impl Seal for Open {
    fn seal(&self, named: &[u8], copy: &mut [u8; COPY]) -> bool {
        let m = boot_abi::kdf::hmac_sha256_2(&[7; 32], named, &copy[..crate::idnotes::NOTE]);
        copy[crate::idnotes::NOTE..][..32].copy_from_slice(&m);
        true
    }
    fn open(&self, named: &[u8], copy: &mut [u8; COPY]) -> bool {
        boot_abi::kdf::hmac_sha256_2(&[7; 32], named, &copy[..crate::idnotes::NOTE]) == copy[crate::idnotes::NOTE..][..32]
    }
}
const FORMER: &[u8] = b"the former password";
const LATER: &[u8] = b"and the later one";

fn kept(password: &[u8]) -> Kept {
    let d = der(300);
    let (mut s, mut k) = (good(&d), Kept::new());
    s.given.password = password;
    k.keep(&s, &[]).unwrap();
    k
}
/// As after a start: what was found, and the password.
fn started(d: &Disk) -> (Result<Found, BlockErr>, Vec<u8>) {
    let (mut n, mut k, mut page) = (Notes::new(0), kept(b"what was in memory"), [9; COPY]);
    let found = n.look(d).and_then(|_| fetch(&n, d, &Open, &mut k, &mut page));
    assert!(page == [0; COPY] || d.dead);
    (found, k.setting(&[]).map_or(vec![], |s| s.given.password.to_vec()))
}

#[test]
fn on_the_disk_the_former_password_goes() {
    let (mut d, mut n, mut page) = (Disk::new(), Notes::new(0), [0; COPY]);
    assert_eq!(started(&d), (Ok(Found::Nothing), vec![]));
    assert_eq!(store(&mut n, &mut d, &Open, &kept(FORMER), &mut page), Ok(true));
    assert_eq!((started(&d), page == [0; COPY]), ((Ok(Found::Here), FORMER.to_vec()), true));
    assert_eq!(store(&mut n, &mut d, &Open, &kept(LATER), &mut page), Ok(true));
    assert_eq!((started(&d), d.has(FORMER), d.has(LATER)), ((Ok(Found::Here), LATER.to_vec()), false, true));
    let mut k = kept(LATER);
    remove(&mut n, &mut d, &mut k).unwrap();
    assert_eq!((started(&d), d.has(LATER), k.is_empty()), ((Ok(Found::Nothing), vec![]), false, true));
}

#[test]
fn a_disk_that_stops_leaves_one_of_the_two() {
    let (mut first, mut n, mut page) = (Disk::new(), Notes::new(0), [0; COPY]);
    store(&mut n, &mut first, &Open, &kept(FORMER), &mut page).unwrap();
    let mut seen = [0; 3];
    for left in 0..=40 {
        let mut d = Disk { s: first.s.clone(), left, dead: false };
        let mut n = Notes::new(0);
        n.look(&d).unwrap();
        let said = store(&mut n, &mut d, &Open, &kept(LATER), &mut page);
        assert!(page == [0; COPY]);
        let (found, password) = started(&d);
        assert_eq!(found, Ok(Found::Here), "{left} writes");
        // what it says is what stands there
        match said {
            Err(_) => assert_eq!(password, FORMER),
            Ok(both) => assert_eq!((password, both), (LATER.to_vec(), !d.has(FORMER) && left >= 34), "{left} writes"),
        }
        seen[said.map_or(0, |both| 1 + usize::from(both))] += 1;
    }
    assert!(seen.iter().all(|n| *n > 0), "{seen:?}");
}

#[test]
fn what_does_not_open_is_damaged_and_a_silent_disk_is_no_empty_one() {
    let (mut d, mut n, mut page) = (Disk::new(), Notes::new(0), [0; COPY]);
    store(&mut n, &mut d, &Open, &kept(FORMER), &mut page).unwrap();
    for copy in 0..2 {
        d.s[copy * 16][20] ^= 1;
    }
    assert_eq!(started(&d), (Ok(Found::Damaged), vec![]));
    // a note that opens and is no setting
    n.write(&mut d, &Open, &LINE, b"something else", &mut page).unwrap();
    assert_eq!(started(&d), (Ok(Found::Damaged), vec![]));
    let mut k = kept(FORMER);
    d.dead = true;
    assert_eq!((fetch(&n, &d, &Open, &mut k, &mut page), k.is_empty(), page == [0; COPY]), (Err(BlockErr::Io), true, true));
    // taking it away ends its use, also when the disk does not answer
    let mut k = kept(FORMER);
    assert_eq!((remove(&mut n, &mut d, &mut k), k.is_empty()), (Err(BlockErr::Io), true));
}
