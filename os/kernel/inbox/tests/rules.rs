// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0

use inbox::{Answer::*, *};
use std::collections::HashMap;
use std::net::IpAddr;

const DAY: u64 = 86400;
const START: u64 = 1_900_000_000;

mod disk;
use disk::{Disk, LANDS};

fn disk(places: u32, apart: u32) -> Disk {
    Disk::new(places * (SLOT_BLOCKS - 1 + apart) - (apart - 1), apart)
}

/// Not a real one: turns the bytes and puts the number in front.
struct Turn;
impl Seal for Turn {
    fn generation(&self) -> u32 {
        1
    }
    fn seal(&mut self, id: u64, message: &[u8]) -> Option<Vec<u8>> {
        Some(id.to_le_bytes().into_iter().chain(message.iter().map(|b| !b)).collect())
    }
}
struct Broken(Option<usize>);
impl Seal for Broken {
    fn generation(&self) -> u32 {
        1
    }
    fn seal(&mut self, _: u64, _: &[u8]) -> Option<Vec<u8>> {
        self.0.map(|n| vec![7; n])
    }
}

fn unseal(id: u64, sealed: &[u8]) -> Message {
    assert_eq!(sealed[..8], id.to_le_bytes());
    Message::read(&sealed[8..].iter().map(|b| !b).collect::<Vec<_>>()).unwrap()
}

fn encode(text: &str) -> String {
    text.bytes().map(|b| if b.is_ascii_alphanumeric() { char::from(b).to_string() } else { format!("%{b:02X}") }).collect()
}

fn form(name: &str, email: &str, topic: &str, text: &str) -> Vec<u8> {
    format!("name={}&email={}&subject={}&message={}&more=", encode(name), encode(email), encode(topic), encode(text)).into_bytes()
}

fn wrote(text: &str) -> Vec<u8> {
    form("Ada", "ada@garden.example", "demo", &format!("About the garden: {text}"))
}

/// From the process that reads the form, as bytes, to the keeper.
fn said(form: &[u8]) -> Said {
    let bytes = Said::read(form).write();
    assert!(bytes.len() <= MOST + 1);
    Said::take(&bytes).unwrap()
}

/// So long after the clock has gone on evenly for an hour, see `opened`.
fn at(up: u64) -> Time {
    Time { up: 3600 + up, clock: Some(START + up) }
}

fn from(n: u32) -> IpAddr {
    IpAddr::from(n.to_be_bytes())
}

fn opened(disk: Disk) -> Inbox<Disk> {
    let apart = disk.apart;
    let mut inbox = Inbox::open(disk, apart).unwrap().0;
    inbox.tidy(Time { up: 0, clock: Some(START - 3600) });
    inbox
}

fn texts(inbox: &mut Inbox<Disk>) -> Vec<String> {
    inbox.list().iter().map(|e| unseal(e.id, &inbox.sealed(e.id).unwrap()).text.replace("About the garden: ", "")).collect()
}

/// What the form says to one message.
fn says(form: &[u8]) -> Answer {
    opened(disk(3, 1)).accept(&said(form), Some(from(1)), at(0), 1, &mut Turn)
}

#[test]
fn a_message_goes_in_and_comes_out() {
    let mut inbox = opened(disk(4, 1));
    let f = b"subject=personal+data&name=+Ada+%C8%98tefan+&message=Hello%2C%0D%0Athe+%3Cb%3Ewall%3C%2Fb%3E%0Dis+100%25+done.%0A&email=ada%2Bx%40garden.example&more=";
    assert_eq!(inbox.accept(&said(f), Some(from(1)), at(5), 9, &mut Turn), Thanks);
    let e = inbox.list()[0];
    assert_eq!((e.came_in, e.answered), (Some(START + 5), None));
    let m = unseal(e.id, &inbox.sealed(e.id).unwrap());
    let want = Message { name: "Ada Ștefan".into(), email: "ada+x@garden.example".into(), topic: "personal data".into(), text: "Hello,\nthe <b>wall</b>\nis 100% done.".into() };
    assert_eq!(m, want);
    assert_eq!(inbox.sealed(e.id + 1), None);
    assert!(!inbox.close().data.iter().any(|b| b.windows(6).any(|w| w == b"garden")), "nothing is written unsealed");
}

#[test]
fn a_form_is_read_strictly() {
    let good = "name=Ada&email=a@b.example&subject=demo&message=0123456789";
    assert_eq!(says(good.as_bytes()), Thanks, "the hidden field may be missing");
    for bad in [
        "", "name=Ada", "&", &good.replace("name=Ada&", ""), &format!("{good}&"), &format!("{good}&name=Bob"), &format!("{good}&company=x"),
        &format!("{good}&more"), &format!("{good}%"), &format!("{good}%4"), &format!("{good}%+4"), &format!("{good}%zz"), &format!("{good}%ff"),
        &format!("{good}&more=&more="),
    ] {
        assert_eq!(says(bad.as_bytes()), TryAgain(Field::Form), "{bad}");
    }
    assert_eq!(says(good.replace("0123456789", "a%3db=c%26d9 0 1".replace(' ', "+").as_str()).as_bytes()), Thanks, "a second = belongs to the value");
    for (name, email, topic, text, want) in [
        ("A", "a@b.example", "demo", "0123456789", TryAgain(Field::Name)),
        ("  A  ", "a@b.example", "demo", "0123456789", TryAgain(Field::Name)),
        ("Șt", "a@b.example", "demo", "0123456789", Thanks),
        ("A\nB", "a@b.example", "demo", "0123456789", TryAgain(Field::Name)),
        ("A\tB", "a@b.example", "demo", "0123456789", TryAgain(Field::Name)),
        ("Ada", "a@b.example", &"d".repeat(41), "0123456789", TryAgain(Field::Topic)),
        ("Ada", "a@b.example", "a\nb", "0123456789", TryAgain(Field::Topic)),
        ("Ada", "a@b.example", "", "0123456789", TryAgain(Field::Topic)),
        ("Ada", "a@b.example", "other", "012345678", TryAgain(Field::Message)),
        ("Ada", "a@b.example", "other", "012345678\u{0}\u{202e}\u{61c}\u{200e}\u{200f}", TryAgain(Field::Message)),
    ] {
        assert_eq!(says(&form(name, email, topic, text)), want, "{name:?} {topic} {text:?}");
    }
    let long = |name: usize, text: usize| says(&form(&"n".repeat(name), "a@b.example", "demo", &"x".repeat(text)));
    assert_eq!([long(100, 2000), long(101, 2000), long(100, 2001)], [Thanks, TryAgain(Field::Name), TryAgain(Field::Message)]);
    let lines = "a\r\n".repeat(999) + "ab";
    assert_eq!(says(&form("Ada", "a@b.example", "demo", &lines)), Thanks, "a line end counts as one character");
}

#[test]
fn an_address() {
    let mail = |m: &str| says(&form("Ada", m, "demo", "0123456789"));
    for ok in ["a@b.example", "a.b+c@d.e.example", "ö@b.example", " a@b.example\n", &format!("{}@b.example", "a".repeat(244))] {
        assert_eq!(mail(ok), Thanks, "{ok}");
    }
    for bad in [
        "", "a", "a@", "@b.example", "a@b", "a@.example", "a@b.", "a@b..example", "a@b@c.example", "a b@c.example", "a@b.example\nBcc:x@y.example",
        "a@b.example,c", "<a@b.example>", "a@b.example;c", "\"a\"@b.example", "a:b@c.example", "a(b)@c.example", "a@[b.c]", "a\\@b.example",
        &format!("{}@b.example", "a".repeat(245)),
    ] {
        assert_eq!(mail(bad), TryAgain(Field::Email), "{bad}");
    }
}

#[test]
fn a_robot_is_thanked_and_nothing_is_stored() {
    let mut inbox = opened(disk(3, 1));
    let f = [wrote("x"), b"buy".to_vec()].concat();
    assert_eq!(inbox.accept(&said(&f), Some(from(1)), at(0), 1, &mut Turn), Thanks);
    assert_eq!((inbox.list().len(), inbox.close().steps), (0, 0));
}

#[test]
fn a_message_may_be_as_long_in_every_alphabet() {
    let most = |letter: &str| (1..=2000).rev().find(|n| says(&form("Ada", "ada@garden.example", "demo", &letter.repeat(*n))) == Thanks);
    assert_eq!([most("a"), most("ж"), most("壁"), most("😀")], [Some(2000), Some(2000), Some(2000), Some(2000)]);
    assert_eq!(says(&[b'a'; FORM + 1]), TryAgain(Field::Long));
    assert_eq!(says(&[b'a'; FORM]), TryAgain(Field::Form));
}

#[test]
fn one_sender_alone_does_not_close_the_form() {
    let mut inbox = opened(disk(200, 1));
    let mut send = |who: IpAddr, up| inbox.accept(&said(&wrote("x")), Some(who), at(up), 1, &mut Turn);
    let stored = (0..DAY).step_by(300).filter(|up| send(from(1), *up) == Thanks).count();
    assert_eq!(stored, SENDER_DAY);
    assert_eq!([send(from(1), DAY - 1), send(from(2), DAY - 1)], [Busy(Why::Sender), Thanks]);
    assert_eq!(send(from(1), DAY), Thanks, "the first one is a day old");
}

#[test]
fn the_limits() {
    let mut inbox = opened(disk(200, 1));
    let mut send = |who: IpAddr, up| inbox.accept(&said(&wrote("x")), Some(who), at(up), 1, &mut Turn);
    let (a, b): (IpAddr, IpAddr) = ("2001:db8:1:2::1".parse().unwrap(), "2001:db8:1:2:ffff::9".parse().unwrap());
    for n in 0..SENDER_HOUR as u64 {
        assert_eq!(send(if n % 2 == 0 { a } else { b }, n), Thanks);
    }
    assert_eq!(send(a, 10), Busy(Why::Sender), "a /64 is one sender");
    assert_eq!(send("2001:db8:1:3::1".parse().unwrap(), 10), Thanks);
    assert_eq!(send(a, 3599), Busy(Why::Sender));
    assert_eq!(send(a, 3600), Thanks, "the first one is an hour old");
    assert_eq!(send(a, 3600), Busy(Why::Sender));

    for _ in 0..SENDER_HOUR {
        assert_eq!(send("1.2.3.4".parse().unwrap(), 9000), Thanks);
    }
    assert_eq!(send("::ffff:1.2.3.4".parse().unwrap(), 9000), Busy(Why::Sender), "the same address, written in the other way");
    for n in 5..ALL_HOUR as u32 {
        assert_eq!(send(from(n), 9000), Thanks);
    }
    assert_eq!(send(from(99), 9000), Busy(Why::Everybody));
    let mut stored = SENDER_HOUR + 2 + ALL_HOUR;
    for up in (20_000..).step_by(3600) {
        let n = (0..ALL_HOUR as u32).take_while(|n| send(from(up as u32 + n), up) == Thanks).count();
        stored += n;
        if n < ALL_HOUR {
            break;
        }
    }
    assert_eq!(stored, ALL_DAY);
    assert_eq!(send(from(1), DAY - 1), Busy(Why::Everybody));
    assert_eq!(send(from(1), DAY), Thanks);
}

#[test]
fn a_mistake_does_not_count() {
    let mut inbox = opened(disk(9, 1));
    for _ in 0..20 {
        assert_eq!(inbox.accept(&said(&form("Ada", "ada", "demo", "0123456789")), Some(from(1)), at(0), 1, &mut Turn), TryAgain(Field::Email));
        assert_eq!(inbox.accept(&said(&wrote("x")), Some(from(1)), at(0), 1, &mut Broken(None)), Busy(Why::Failed));
    }
    assert_eq!(inbox.accept(&said(&wrote("x")), Some(from(1)), at(0), 1, &mut Turn), Thanks);
}

#[test]
fn a_full_store_takes_nothing_and_loses_nothing() {
    let mut inbox = opened(disk(4, 1));
    let send = |inbox: &mut Inbox<Disk>, n: u32| inbox.accept(&said(&wrote(&n.to_string())), Some(from(n)), at(n.into()), n, &mut Turn);
    assert_eq!([1, 2, 3, 4].map(|n| send(&mut inbox, n)), [Thanks, Thanks, Thanks, Busy(Why::Full)]);
    let ids: Vec<u64> = inbox.list().iter().map(|e| e.id).collect();
    assert_eq!(inbox.answered(ids[2], at(9)), Done::Yes, "there is always a place for this");
    assert_eq!(texts(&mut inbox), ["3", "2", "1"]);
    assert_eq!(inbox.delete(ids[0]), Done::Yes);
    assert_eq!((inbox.delete(ids[0]), inbox.answered(ids[0], at(9))), (Done::Unknown, Done::Unknown));
    assert_eq!(send(&mut inbox, 5), Thanks);
    assert_eq!(texts(&mut inbox), ["5", "2", "1"]);
    assert_ne!(inbox.list()[0].id, ids[0], "the number of a deleted message does not come back");
    assert_eq!(texts(&mut opened(inbox.close())), ["5", "2", "1"]);
}

#[test]
fn sealed_bytes_that_do_not_fit() {
    let room = SLOT_BLOCKS as usize * BLOCK - 44;
    let mut inbox = opened(disk(3, 1));
    assert_eq!(inbox.accept(&said(&wrote("x")), Some(from(1)), at(0), 1, &mut Broken(Some(room + 1))), Busy(Why::Failed));
    assert_eq!(inbox.accept(&said(&wrote("x")), Some(from(1)), at(0), 1, &mut Broken(Some(room))), Thanks);
    let mut inbox = opened(inbox.close());
    let id = inbox.list()[0].id;
    assert_eq!(inbox.sealed(id), Some(vec![7; room]));
    // the longest message with all that sealing adds
    let long = form(&"ж".repeat(100), &format!("{}@b.example", "a".repeat(244)), "personal data", &"😀".repeat(2000));
    struct Around;
    impl Seal for Around {
        fn generation(&self) -> u32 {
            1
        }
        fn seal(&mut self, _: u64, m: &[u8]) -> Option<Vec<u8>> {
            Some([m, &[1; SEALING]].concat())
        }
    }
    assert_eq!(opened(disk(2, 1)).accept(&said(&long), Some(from(1)), at(0), 1, &mut Around), Thanks);
}

#[test]
fn messages_are_deleted_in_time() {
    let mut inbox = opened(disk(5, 1));
    for n in 1..=2 {
        assert_eq!(inbox.accept(&said(&wrote(&n.to_string())), Some(from(1)), at(0), n, &mut Turn), Thanks);
    }
    let answered = inbox.list()[1].id;
    assert_eq!(inbox.answered(answered, at(10 * DAY)), Done::Yes);
    assert_eq!(inbox.answered(answered, at(50 * DAY)), Done::Yes);
    assert_eq!(inbox.list()[1].answered, Some(Answered::At(START + 10 * DAY)), "the first answer counts");
    assert!(inbox.tidy(at(100 * DAY - 1)));
    assert_eq!(texts(&mut inbox), ["2", "1"]);
    assert!(inbox.tidy(Time { up: 900 * DAY, clock: None }), "a clock that is not trusted deletes nothing");
    assert_eq!(texts(&mut inbox), ["2", "1"]);
    assert!(inbox.tidy(at(100 * DAY - 1)) && !inbox.clock_is_good(at(100 * DAY - 1)), "and is believed only after an hour");
    assert!(inbox.tidy(at(100 * DAY + 3598)));
    assert_eq!(texts(&mut inbox), ["2", "1"]);
    assert!(inbox.tidy(at(100 * DAY + 3599)) && inbox.clock_is_good(at(100 * DAY + 3599)));
    assert_eq!(texts(&mut inbox), ["2"]);
    assert!(inbox.tidy(at(365 * DAY - 1)));
    assert_eq!(texts(&mut inbox), ["2"]);
    assert!(inbox.tidy(at(365 * DAY)));
    assert!(inbox.close().data.iter().flatten().all(|b| *b == 0), "nothing of a deleted message is left");
}

#[test]
fn a_message_from_a_time_without_a_clock() {
    let no_clock = |up| Time { up, clock: None };
    let mut inbox = opened(disk(5, 1));
    for n in 1..=2 {
        assert_eq!(inbox.accept(&said(&wrote(&n.to_string())), Some(from(1)), no_clock(0), n, &mut Turn), Thanks);
    }
    let id = inbox.list()[0].id;
    assert_eq!(inbox.answered(id, no_clock(1)), Done::Yes);
    let mut inbox = opened(inbox.close());
    assert_eq!(inbox.list().iter().map(|e| (e.came_in, e.answered)).collect::<Vec<_>>(), [(None, Some(Answered::Sometime)), (None, None)]);
    assert!(inbox.tidy(at(7)));
    assert_eq!(inbox.list().iter().map(|e| (e.came_in, e.answered)).collect::<Vec<_>>(),
        [(Some(START + 7), Some(Answered::At(START + 7))), (Some(START + 7), None)]);
    let before = inbox.close();
    let mut inbox = opened(before.clone());
    assert!(inbox.tidy(at(8)));
    assert_eq!(texts(&mut inbox), ["2", "1"]);
    assert_eq!(inbox.close().steps, before.steps, "nothing to do means no write");
}

#[test]
fn a_store_that_does_not_fit() {
    let blocks = |n: usize, apart| Inbox::open(Disk { data: vec![[0; BLOCK]; n], ..disk(2, 1) }, apart).map(|_| ()).err();
    assert_eq!([blocks(40, 1), blocks(39, 1), blocks(0, 1), blocks(40, 0)], [None, Some(BadStore::Small), Some(BadStore::Small), Some(BadStore::Small)]);
    assert_eq!([blocks(20 + 127 + 20, 128), blocks(20 + 127 + 19, 128), blocks(40, u32::MAX)], [None, Some(BadStore::Small), Some(BadStore::Small)]);
    assert_eq!(Inbox::open(Disk { unreadable: true, ..disk(2, 1) }, 1).map(|_| ()).err(), Some(BadStore::Unread));

    let mut inbox = opened(disk(3, 1));
    assert_eq!(inbox.accept(&said(&wrote("x")), Some(from(1)), at(0), 1, &mut Turn), Thanks);
    let good = inbox.close();
    let len = 44 + u16::from_le_bytes([good.data[0][6], good.data[0][7]]) as usize;
    assert!(len <= BLOCK && good.data[0][4] == 1);
    // A newer program wrote it: a higher version, and a checksum that holds with it
    let signed = |version: u8| {
        let mut d = good.clone();
        d.data[0][4] = version;
        let under = [&d.data[0][4..8], &d.data[0][12..len]].concat();
        let sum = crc(&under).to_le_bytes();
        d.data[0][8..12].copy_from_slice(&sum);
        d
    };
    assert_eq!(signed(1).data, good.data, "the checksum of this test is the one of the store");
    for version in [2, 255] {
        assert_eq!(Inbox::open(signed(version), 1).map(|_| ()).err(), Some(BadStore::Newer), "and it is not wiped");
    }
    // Only the version byte has changed, in any of its bits: that is damage, and it stops nobody
    for bit in 0..8 {
        let mut flipped = good.clone();
        flipped.data[0][4] ^= 1 << bit;
        let (inbox, damaged) = Inbox::open(flipped, 1).map_err(|e| (e, bit)).unwrap();
        assert_eq!((damaged, inbox.list().len()), (1, 0), "{bit}");
    }
}

/// CRC-32 (IEEE 802.3), written here a second time.
fn crc(bytes: &[u8]) -> u32 {
    !bytes.iter().fold(u32::MAX, |sum, b| (0..8).fold(sum ^ u32::from(*b), |s, _| if s & 1 == 1 { s >> 1 ^ 0xedb8_8320 } else { s >> 1 }))
}

#[test]
fn every_damaged_byte_is_noticed() {
    let mut inbox = opened(disk(3, 1));
    assert_eq!(inbox.accept(&said(&wrote("x")), Some(from(1)), at(0), 1, &mut Turn), Thanks);
    let id = inbox.list()[0].id;
    assert_eq!(inbox.answered(id, at(1)), Done::Yes);
    let good = inbox.close();
    let place = SLOT_BLOCKS as usize;
    let len = 44 + u16::from_le_bytes([good.data[place][6], good.data[place][7]]) as usize;
    assert!(len < BLOCK);
    for byte in 0..len {
        for bit in [1, 0x80] {
            let mut bad = good.clone();
            bad.data[place][byte] ^= bit;
            // also the version byte: it is under the checksum
            let (inbox, damaged) = Inbox::open(bad, 1).map_err(|e| (e, byte)).unwrap();
            assert_eq!((damaged, inbox.list().len()), (1, 0), "{byte}");
            assert!(inbox.close().data.iter().flatten().all(|b| *b == 0), "and wiped");
        }
    }
    let mut inbox = opened(good);
    assert_eq!(texts(&mut inbox), ["x"]);
}

/// What the owner and the senders were told, step by step.
#[derive(Default)]
struct Told {
    there: HashMap<u64, (String, bool)>,
    /// The step that the power cut hit.
    open: Option<u64>,
}

fn story(inbox: &mut Inbox<Disk>, told: &mut Told, first: u32) {
    let long = "wall ".repeat(300);
    for n in first..first + 3 {
        let text = format!("{n} {long}");
        if inbox.accept(&said(&wrote(&text)), Some(from(n)), at(n.into()), n, &mut Turn) != Thanks {
            return;
        }
        told.there.insert(inbox.list()[0].id, (text.trim().into(), false));
    }
    let ids: Vec<u64> = inbox.list().iter().map(|e| e.id).collect();
    for (id, delete) in [(ids[1], false), (ids[0], true), (ids[1], true), (ids[2], false)] {
        told.open = Some(id);
        if (if delete { inbox.delete(id) } else { inbox.answered(id, at(50)) }) != Done::Yes {
            return;
        }
        told.open = None;
        if delete { told.there.remove(&id); } else { told.there.get_mut(&id).unwrap().1 = true; }
    }
}

#[test]
fn the_power_goes_at_every_step() {
    for apart in [1, 4, 128] {
        let mut whole = opened(disk(8, apart));
        story(&mut whole, &mut Told::default(), 1);
        let steps = whole.close().steps;
        assert!(steps > 30);
        for (cut, lands) in (1..=steps).flat_map(|cut| LANDS.map(|l| (cut, l))) {
            let mut told = Told::default();
            let mut inbox = opened(Disk { cut, lands, ..disk(8, apart) });
            story(&mut inbox, &mut told, 1);
            // The power comes back, and goes again at each write while it tidies up
            let after = inbox.close().again();
            for again in 1..=if apart == 1 { 10 } else { 1 } {
                let (mut inbox, _) = Inbox::open(Disk { cut: again, ..after.clone() }, apart).unwrap();
                check(&mut inbox, &told, cut);
                let mut inbox = opened(inbox.close().again());
                check(&mut inbox, &told, cut);
                assert!(inbox.tidy(at(60)));
                if again == 1 {
                    let before = inbox.list().len();
                    let mut more = Told::default();
                    story(&mut inbox, &mut more, 10);
                    assert_eq!(inbox.list().len(), before + 1, "it goes on working");
                    check(&mut inbox, &told, cut);
                }
            }
        }
    }
}

fn check(inbox: &mut Inbox<Disk>, told: &Told, cut: usize) {
    let list = inbox.list();
    for (id, (text, answered)) in &told.there {
        let Some(e) = list.iter().find(|e| e.id == *id) else {
            assert_eq!(told.open, Some(*id), "cut {cut}: a message is lost");
            continue;
        };
        assert!(e.answered.is_some() == *answered || told.open == Some(*id), "cut {cut}: an answer is lost");
        assert_eq!(unseal(*id, &inbox.sealed(*id).unwrap()).text, format!("About the garden: {text}"), "cut {cut}");
    }
}

#[test]
fn a_deleted_message_does_not_come_back() {
    let mut inbox = opened(disk(4, 1));
    assert_eq!(inbox.accept(&said(&wrote("x")), Some(from(1)), at(0), 1, &mut Turn), Thanks);
    let id = inbox.list()[0].id;
    let mut d = inbox.close();
    // The copy with the answer is written; the old one cannot be wiped, and neither can it when the message is deleted
    (d.steps, d.refuse) = (0, |n| (3..=4).contains(&n));
    let mut inbox = opened(d);
    assert_eq!(inbox.answered(id, at(1)), Done::Yes);
    assert_eq!(inbox.delete(id), Done::Failed, "an older copy is still there");
    assert!(inbox.list().is_empty());
    assert!((2..9).any(|up| inbox.tidy(at(up))));
    assert!(inbox.close().data.iter().flatten().all(|b| *b == 0));
}

#[test]
fn a_store_that_refuses_a_write() {
    let mut inbox = opened(Disk { refuse: |n| n == 1, ..disk(3, 1) });
    assert_eq!(inbox.accept(&said(&wrote("x")), Some(from(1)), at(0), 1, &mut Turn), Busy(Why::Failed));
    assert_eq!(inbox.accept(&said(&wrote("x")), Some(from(1)), at(0), 1, &mut Turn), Thanks);
    let id = inbox.list()[0].id;
    let mut d = inbox.close();
    d.refuse = |_| true;
    let mut inbox = opened(d);
    assert_eq!((inbox.answered(id, at(1)), inbox.list()[0].answered), (Done::Failed, None));
    assert_eq!(texts(&mut inbox), ["x"]);
    assert!(!inbox.tidy(at(400 * DAY)));
    assert!(inbox.list().is_empty(), "what is to be deleted is not shown");
}

#[test]
fn only_its_own_bytes_are_a_message() {
    for bad in [&[][..], &[1], &[1, 0], &[0; 8], &[9; 40]] {
        assert_eq!(Message::read(bad), None);
    }
    let field = |f: &str| [&(f.len() as u16).to_le_bytes()[..], f.as_bytes()].concat();
    let good = ["Ada", "a@b.example", "demo", "Hello, you"].map(field).concat();
    assert_eq!(Message::read(&good).unwrap().topic, "demo");
    assert_eq!(Message::read(&[&good[..], &[0]].concat()), None);
    for bad in [["A", "a@b.example", "demo", "Hello, you"], ["Ada", "a@b", "demo", "Hello, you"], ["Ada", "a@b.example", "", "Hello, you"],
        ["Ada", "a@b.example", "demo", "Hello"], ["Ada\nBob", "a@b.example", "demo", "Hello, you"], ["Ada", "a@b.example", "demo", "Hello, \u{202e}you"],
        ["Ada", "a@b.example", "demo", "Hello, you "], ["Ada", "a@b.example", "demo", "Hello,\ryou"]] {
        assert_eq!(Said::take(&[b"m", &bad.map(field).concat()[..]].concat()), None, "{bad:?}: no form could have said that");
    }
    for bad in [&b""[..], b"m", b"rr", b"6", b"/", b"x"] {
        assert_eq!(Said::take(bad), None);
    }
}

#[test]
fn tidy_says_when_something_is_left() {
    for (came_in, now) in [(at(0), at(400 * DAY)), (Time { up: 0, clock: None }, at(1))] {
        let mut inbox = opened(disk(4, 1));
        assert_eq!(inbox.accept(&said(&wrote("x")), Some(from(1)), came_in, 1, &mut Turn), Thanks);
        let mut inbox = opened(Disk { refuse: |_| true, ..inbox.close() });
        assert!(!inbox.tidy(now), "{came_in:?}");
        let mut inbox = opened(Disk { refuse: |_| false, ..inbox.close() });
        assert!(inbox.tidy(now) && inbox.list().iter().all(|e| e.came_in == now.clock));
    }
}

#[test]
fn a_sender_that_nobody_knows() {
    let mut inbox = opened(disk(200, 1));
    let mut send = |who: Option<IpAddr>| inbox.accept(&said(&wrote("x")), who, at(0), 1, &mut Turn);
    for _ in 0..ALL_HOUR {
        assert_eq!(send(None), Thanks, "only the limit for all together counts");
    }
    assert_eq!([send(None), send(Some(from(1)))], [Busy(Why::Everybody); 2]);
}

#[test]
fn a_clock_that_jumps_deletes_nothing() {
    let mut inbox = opened(disk(4, 1));
    assert_eq!(inbox.accept(&said(&wrote("x")), None, at(0), 1, &mut Turn), Thanks);
    let wrong = |up: u64| Time { up: 3600 + up, clock: Some(START + 400 * DAY + up) };
    assert!(inbox.tidy(wrong(60)) && inbox.tidy(wrong(3000)));
    assert_eq!(texts(&mut inbox), ["x"], "set wrong for less than an hour");
    assert!(inbox.tidy(at(3100)) && inbox.tidy(at(3160)) && !inbox.clock_is_good(at(3160)));
    assert!(inbox.tidy(Time { up: 3600 + 6800, clock: Some(START + 6800 + 59) }), "a small correction is none");
    assert!(inbox.clock_is_good(at(6801)));
    assert_eq!(inbox.list()[0].came_in, Some(START));
}

#[test]
fn a_store_is_read_in_pieces() {
    let mut inbox = opened(disk(9, 8));
    for n in 1..=5 {
        assert_eq!(inbox.accept(&said(&wrote(&n.to_string())), Some(from(n)), at(0), n, &mut Turn), Thanks);
    }
    assert_eq!(inbox.taken(), (5, 8));
    let mut opening = Opening::new(inbox.close(), 8).unwrap();
    assert_eq!([4, 4, 0, 1, 1].map(|n| opening.step(n).unwrap()), [false, false, false, true, true]);
    let (mut inbox, damaged) = opening.done().unwrap();
    assert_eq!((damaged, texts(&mut inbox).len(), inbox.taken()), (0, 5, (5, 8)));
}

/// The connection can end anywhere. Whatever is left is a message of its own, or has to be corrected, and is said in one way only.
#[test]
fn a_form_that_is_cut_at_every_length() {
    let mut whole = form("Ada Ștefan", "ada@garden.example", "personal data", "About the wall: 100% done, 壁 and 😀.\r\nAda");
    whole.truncate(whole.len() - "&more=".len());
    let full = said(&whole);
    assert!(matches!(full, Said::Message(_)));
    let text = whole.windows(9).position(|w| w == b"&message=").unwrap() + 9;
    for n in 0..whole.len() {
        let part = said(&whole[..n]);
        assert_ne!(part, full, "{n}");
        assert!(n >= text || matches!(part, Said::Wrong(_)), "{n}: {part:?}");
        // and a percent sign at the very end, with none or one of its two digits
        for end in ["%", "%4", "%e", "%%", "&%", "=%"] {
            assert!(matches!(said(&[&whole[..n], end.as_bytes()].concat()), Said::Wrong(_)), "{n} {end}");
        }
    }
}

/// Closes with the pair of this generation.
struct Pair(u32);
impl Seal for Pair {
    fn seal(&mut self, id: u64, message: &[u8]) -> Option<Vec<u8>> {
        Turn.seal(id, message)
    }
    fn generation(&self) -> u32 {
        self.0
    }
}

#[test]
fn only_messages_of_an_older_key_pair_are_given_up() {
    let filled = || {
        let mut inbox = opened(disk(9, 1));
        assert_eq!(inbox.newest_key(), 0);
        for (n, key) in [(1, 1), (2, 2), (3, 1), (4, 3), (5, 1)] {
            assert_eq!(inbox.accept(&said(&wrote(&n.to_string())), None, at(0), n, &mut Pair(key)), Thanks);
        }
        // a time that is written later keeps the pair
        let first = inbox.list().last().unwrap().id;
        assert_eq!((inbox.answered(first, at(1)), inbox.newest_key()), (Done::Yes, 3));
        inbox
    };
    let mut inbox = opened(filled().close());
    assert!(inbox.give_up(1, 4) && inbox.taken().0 == 5, "nothing is older than the first");
    assert!(!inbox.give_up(2, 2) && inbox.taken().0 == 3, "two at a time");
    assert!(inbox.give_up(2, 2) && inbox.give_up(2, 2));
    assert_eq!(texts(&mut inbox), ["4", "2"], "the later ones stay, also the one of a pair that is not there");
    assert_eq!(texts(&mut opened(inbox.close())), ["4", "2"]);
    // and the power goes at each step of it
    for (cut, lands) in (1..=20).flat_map(|cut| LANDS.map(|l| (cut, l))) {
        let mut inbox = opened(Disk { cut, lands, ..filled().close().again() });
        let done = inbox.give_up(2, 9);
        let mut inbox = opened(inbox.close().again());
        assert!(!done || texts(&mut inbox) == ["4", "2"], "{cut} {lands:?}");
        assert!(inbox.give_up(2, 9));
        assert_eq!(texts(&mut inbox), ["4", "2"], "{cut} {lands:?}");
    }
}
