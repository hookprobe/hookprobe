// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The module's serial stream: frames out of bytes, and three messages out of frames.
//!
//! The layouts are those of "u-blox 8 / u-blox M8 Receiver description" (UBX-13003221,
//! R28), sections 32.16.4, 32.17.20 and 32.17.24. The manual shows the places of the
//! bits in drawings only; they were read from the drawings.
//!
//! The F10 has the same satellite and status messages, and its gain in another one, once
//! for each band it receives: "u-blox F10 SPG 6.00 Interface description" (UBX-23002975,
//! R02), sections 3.13.6, 3.14.13 and 3.14.17. **Only the block of the band at 1575.42 MHz
//! is read**, since that is the band the satellite message gives the carrier of for GPS
//! and Galileo (its table 4).

/// The longest payload of the three messages: a satellite list of 255.
pub const MAX_PAYLOAD: usize = 8 + 255 * 12;
/// Two bytes to begin, class, number, two of length, and two of checksum.
pub const AROUND: usize = 8;
const FRAME: usize = MAX_PAYLOAD + AROUND;

/// Class and number of the message with the gain, the noise and the antenna.
pub const HARDWARE: (u8, u8) = (0x0A, 0x09);
/// Of the one an F10 has in its place.
pub const BANDS: (u8, u8) = (0x0A, 0x38);
/// Of the one with the satellites.
pub const SATELLITES: (u8, u8) = (0x01, 0x35);
/// Of the one with the fix.
pub const STATUS: (u8, u8) = (0x01, 0x03);

/// A frame whose checksum held.
#[derive(Clone, Copy)]
pub struct Frame<'a> {
    pub class: u8,
    pub id: u8,
    pub payload: &'a [u8],
}

/// Running counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    pub frames: u64,
    /// What looked like a frame and had a checksum that did not hold.
    pub bad_checksum: u64,
    /// Bytes that belong to no frame: text sentences, and what is left of broken frames.
    pub skipped: u64,
}

/// The checksum over class, number, length and payload.
pub fn checksum(bytes: &[u8]) -> [u8; 2] {
    let (mut a, mut b) = (0u8, 0u8);
    for &x in bytes {
        a = a.wrapping_add(x);
        b = b.wrapping_add(a);
    }
    [a, b]
}

/// The frame that asks the module to send a message with every `rate`th solution on the
/// line this frame comes in by, or not at all for 0 (UBX-CFG-MSG, section 32.10.18.3).
///
/// It changes what the module does now and saves nothing in it.
pub fn set_rate(message: (u8, u8), rate: u8) -> [u8; 11] {
    let mut f = [0xB5, 0x62, 0x06, 0x01, 3, 0, message.0, message.1, rate, 0, 0];
    let [a, b] = checksum(&f[2..9]);
    (f[9], f[10]) = (a, b);
    f
}

/// The same for an F10, which knows a message by the key of its rate on one line
/// (UBX-CFG-VALSET, section 3.10.5.1; the keys are in section 4.9.10).
///
/// It is written to the working memory alone, so it saves nothing in the module either.
pub fn set_rate_by_key(key: u32, rate: u8) -> [u8; 17] {
    let k = key.to_le_bytes();
    let mut f = [0xB5, 0x62, 0x06, 0x8A, 9, 0, 0, 1, 0, 0, k[0], k[1], k[2], k[3], rate, 0, 0];
    let [a, b] = checksum(&f[2..15]);
    (f[15], f[16]) = (a, b);
    f
}

/// Whether a frame is the module's answer to one of the two requests, and which: `true` for done,
/// `false` for refused. It does not say which message was asked for.
pub fn rate_answer(frame: &Frame<'_>) -> Option<bool> {
    match (frame.class, frame.id, frame.payload) {
        (0x05, id @ (0 | 1), [0x06, 0x01 | 0x8A]) => Some(id == 1),
        _ => None,
    }
}

/// Finds frames in the bytes of a serial line, in pieces of any length.
///
/// What begins like a frame and is not one costs its first byte only: the search goes on
/// right behind it, so a real frame inside it is still found once its bytes are there. A
/// frame longer than [`MAX_PAYLOAD`] is passed over like any other bytes.
pub struct Reader {
    held: [u8; FRAME],
    len: usize,
    stats: Stats,
}

impl Default for Reader {
    fn default() -> Self {
        Self::new()
    }
}

impl Reader {
    pub const fn new() -> Self {
        Reader { held: [0; FRAME], len: 0, stats: Stats { frames: 0, bad_checksum: 0, skipped: 0 } }
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// Bytes held because they may be the beginning of a frame.
    pub fn held(&self) -> usize {
        self.len
    }

    /// The next bytes of the line. `sink` gets each frame as its last byte arrives.
    pub fn push(&mut self, bytes: &[u8], mut sink: impl FnMut(Frame<'_>)) {
        for &b in bytes {
            // `settle` leaves less than a whole frame, so there is room
            self.held[self.len] = b;
            self.len += 1;
            self.settle(&mut sink);
        }
    }

    fn settle(&mut self, sink: &mut impl FnMut(Frame<'_>)) {
        let mut at = 0;
        while at < self.len {
            let rest = &self.held[at..self.len];
            let whole = match rest {
                [0xB5] | [0xB5, 0x62] | [0xB5, 0x62, _] | [0xB5, 0x62, _, _] | [0xB5, 0x62, _, _, _] => break,
                [0xB5, 0x62, _, _, low, high, ..] => AROUND + u16::from_le_bytes([*low, *high]) as usize,
                _ => usize::MAX,
            };
            if whole > FRAME {
                self.stats.skipped += 1;
                at += 1;
                continue;
            }
            if rest.len() < whole {
                break;
            }
            let (body, sum) = rest[2..whole].split_at(whole - 4);
            if checksum(body) == *sum {
                self.stats.frames += 1;
                sink(Frame { class: body[0], id: body[1], payload: &body[4..] });
                at += whole;
            } else {
                self.stats.bad_checksum += 1;
                self.stats.skipped += 1;
                at += 1;
            }
        }
        if at > 0 {
            self.held.copy_within(at..self.len, 0);
            self.len -= at;
        }
    }
}

/// What the module says of its antenna.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Antenna {
    /// It has not looked yet, does not know, or gave a value the manual does not have.
    Unknown,
    Fine,
    Short,
    Open,
}

/// The module's own verdict on a disturbance. Its word, handed on and judged by nobody here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flag {
    /// Switched off, or not known.
    Unknown,
    No,
    /// Seen. For the reception flag: with a fix all the same.
    Yes,
    /// For the reception flag: seen, and no fix. For the other: several indications.
    Strongly,
}

impl Flag {
    const fn of(bits: u8) -> Flag {
        match bits & 3 {
            0 => Flag::Unknown,
            1 => Flag::No,
            2 => Flag::Yes,
            _ => Flag::Strongly,
        }
    }
}

/// The highest gain figure: the whole of the gain there is.
pub const FULL_GAIN: u16 = 8191;

/// From the hardware message of an M8, or an F10's block for the band at 1575.42 MHz.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hardware {
    /// The gain control's figure, 0 to [`FULL_GAIN`].
    pub gain: u16,
    /// The noise level as the module gives it. The manual states no unit.
    pub noise: u16,
    pub antenna: Antenna,
    /// The module's flag for a disturbed reception. An F10 whose firmware has a message of
    /// its own for it leaves this one unknown.
    pub disturbed: Flag,
}

/// From the status message. The time to a fix and the time since start are not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    /// A position from satellites, within the limits set in the module. Dead reckoning
    /// alone and a time alone are none.
    pub fix: bool,
    /// The module's flag for signals that are not what they seem, of this moment only.
    pub doubtful: Flag,
}

/// One satellite, as far as it is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Satellite {
    /// The number of the system: 0 GPS, 2 Galileo.
    pub system: u8,
    /// Carrier to noise, dB-Hz.
    pub carrier: u8,
    /// 0 to 7. From 4 on its code is locked and its time known.
    pub quality: u8,
}

/// From the satellite message. **Which satellite, and where in the sky, is not read**: a
/// list of those with the time says where on Earth the module is.
#[derive(Clone, Copy)]
pub struct Satellites<'a>(&'a [u8]);

impl<'a> Satellites<'a> {
    pub fn iter(&self) -> impl Iterator<Item = Satellite> + 'a {
        self.0.as_chunks::<12>().0.iter().map(|s| Satellite { system: s[0], carrier: s[2], quality: s[8] & 7 })
    }

    pub fn count(&self) -> usize {
        self.0.len() / 12
    }
}

impl core::fmt::Debug for Satellites<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Satellites({})", self.count())
    }
}

#[derive(Debug, Clone, Copy)]
pub enum Message<'a> {
    Hardware(Hardware),
    Satellites(Satellites<'a>),
    Status(Status),
}

/// Why a frame of one of these messages was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Not as long as the message is, or as its own count says.
    Length,
    /// A version of the message this was not written for.
    Version,
    /// A gain above the whole.
    Gain,
    /// No block of the band at 1575.42 MHz.
    Band,
}

fn hardware<'a>(noise: [u8; 2], gain: [u8; 2], antenna: u8, flag: u8) -> Result<Option<Message<'a>>, Error> {
    let gain = u16::from_le_bytes(gain);
    if gain > FULL_GAIN {
        return Err(Error::Gain);
    }
    let antenna = match antenna {
        2 => Antenna::Fine,
        3 => Antenna::Short,
        4 => Antenna::Open,
        _ => Antenna::Unknown,
    };
    Ok(Some(Message::Hardware(Hardware { gain, noise: u16::from_le_bytes(noise), antenna, disturbed: Flag::of(flag) })))
}

/// Reads a frame. `Ok(None)` for a message that is none of these.
pub fn read<'a>(frame: &Frame<'a>) -> Result<Option<Message<'a>>, Error> {
    let p = frame.payload;
    match (frame.class, frame.id) {
        HARDWARE => {
            if p.len() != 60 {
                return Err(Error::Length);
            }
            hardware([p[16], p[17]], [p[18], p[19]], p[20], p[22] >> 2)
        }
        BANDS => {
            if p.len() < 4 {
                return Err(Error::Length);
            }
            if p[0] != 0 {
                return Err(Error::Version);
            }
            if p.len() != 4 + 24 * p[1] as usize {
                return Err(Error::Length);
            }
            let b = p[4..].as_chunks::<24>().0.iter().find(|b| b[0] == 0).ok_or(Error::Band)?;
            hardware([b[12], b[13]], [b[14], b[15]], b[2], b[1])
        }
        SATELLITES => {
            if p.len() < 8 {
                return Err(Error::Length);
            }
            if p[4] != 1 {
                return Err(Error::Version);
            }
            if p.len() != 8 + 12 * p[5] as usize {
                return Err(Error::Length);
            }
            Ok(Some(Message::Satellites(Satellites(&p[8..]))))
        }
        STATUS => {
            if p.len() != 16 {
                return Err(Error::Length);
            }
            Ok(Some(Message::Status(Status { fix: p[5] & 1 == 1 && matches!(p[4], 2..=4), doubtful: Flag::of(p[7] >> 3) })))
        }
        _ => Ok(None),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn framed(class: u8, id: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0xB5, 0x62, class, id];
        out.extend((payload.len() as u16).to_le_bytes());
        out.extend(payload);
        let sum = checksum(&out[2..]);
        out.extend(sum);
        out
    }

    fn all(reader: &mut Reader, bytes: &[u8], piece: usize) -> Vec<(u8, u8, Vec<u8>)> {
        let mut got = Vec::new();
        for part in bytes.chunks(piece) {
            reader.push(part, |f| got.push((f.class, f.id, f.payload.to_vec())));
        }
        got
    }

    #[test]
    fn the_checksum_is_worked_out_by_hand() {
        // 1; 1+2 = 3; 3+3 = 6: the first sum is 6, the second 1 + 3 + 6
        assert_eq!(checksum(&[1, 2, 3]), [6, 10]);
        assert_eq!(checksum(&[255, 2]), [1, 0]);
    }

    #[test]
    fn a_request_is_a_frame_and_its_answer_is_read() {
        let f = set_rate(HARDWARE, 1);
        assert_eq!(f, framed(0x06, 0x01, &[0x0A, 0x09, 1])[..]);
        // 6+1+3+0+10+9+1 = 30; the second sum is 6+7+10+10+20+29+30 = 112
        assert_eq!(f[9..], [30, 112]);
        let f = set_rate_by_key(0x2091_035A, 1);
        assert_eq!(f, framed(0x06, 0x8A, &[0, 1, 0, 0, 0x5A, 0x03, 0x91, 0x20, 1])[..]);
        let answer = |class, id, payload: &[u8]| rate_answer(&Frame { class, id, payload });
        assert_eq!([1, 0, 2].map(|id| answer(5, id, &[6, 1])), [Some(true), Some(false), None]);
        assert_eq!(answer(5, 1, &[6, 0x8A]), Some(true));
        assert_eq!((answer(5, 1, &[6, 0]), answer(1, 1, &[6, 1]), answer(5, 1, &[6, 1, 0])), (None, None, None));
    }

    #[test]
    fn frames_come_out_of_text_and_broken_frames_in_pieces_of_any_length() {
        let (one, two) = (framed(1, 3, &[7; 16]), framed(10, 9, &[0xB5; 60]));
        let mut broken = framed(1, 0x35, &[1; 20]);
        broken[9] ^= 1;
        // a beginning whose length reaches over the two frames behind it
        let swallows = [0xB5, 0x62, 1, 0x35, 60, 0];
        let line = [&b"$GNTXT,01*00\r\n"[..], &one, &broken, &swallows, &two, &one, &[0xB5], &one].concat();
        for piece in [1, 2, 7, 64, line.len()] {
            let mut r = Reader::new();
            let got = all(&mut r, &line, piece);
            assert_eq!(got.iter().map(|g| (g.0, g.1, g.2.len())).collect::<Vec<_>>(), [(1, 3, 16), (10, 9, 60), (1, 3, 16), (1, 3, 16)], "piece {piece}");
            assert_eq!((r.stats().frames, r.stats().bad_checksum, r.held()), (4, 2, 0));
            assert_eq!(r.stats().skipped as usize, line.len() - 3 * one.len() - two.len());
        }
    }

    #[test]
    fn the_longest_frame_is_read_and_a_longer_one_passed_over() {
        let mut r = Reader::new();
        let line = [framed(1, 0x35, &[0; MAX_PAYLOAD]), framed(1, 0x35, &[0; MAX_PAYLOAD + 1]), framed(1, 3, &[0; 16])].concat();
        assert_eq!(all(&mut r, &line, 100).iter().map(|g| g.2.len()).collect::<Vec<_>>(), [MAX_PAYLOAD, 16]);
    }

    #[test]
    fn what_is_held_and_what_is_listed_is_counted() {
        // a list of 255 satellites, twelve bytes each, behind eight
        assert_eq!(MAX_PAYLOAD, 3_068);
        let mut r = Reader::new();
        assert_eq!(all(&mut r, &framed(1, 3, &[0; 16])[..9], 9), []);
        assert_eq!(r.held(), 9);
        assert_eq!([0, 12, 36].map(|bytes| Satellites(&[0; 36][..bytes]).count()), [0, 1, 3]);
    }

    #[test]
    fn each_field_is_read_from_its_own_place() {
        // every byte that is not read is set, so that reading one would show
        let mut p = [0xFF; 60];
        p[16..23].copy_from_slice(&[0x34, 0x12, 0xFF, 0x1F, 2, 0xFF, 0b1111_0111]);
        let read_it = |p: &[u8]| match read(&Frame { class: 0x0A, id: 0x09, payload: p }) {
            Ok(Some(Message::Hardware(h))) => Ok(h),
            Err(e) => Err(e),
            other => panic!("{other:?}"),
        };
        assert_eq!(read_it(&p), Ok(Hardware { gain: 8191, noise: 0x1234, antenna: Antenna::Fine, disturbed: Flag::No }));
        for (value, is) in [(0, Antenna::Unknown), (1, Antenna::Unknown), (3, Antenna::Short), (4, Antenna::Open), (5, Antenna::Unknown)] {
            p[20] = value;
            assert_eq!(read_it(&p).unwrap().antenna, is);
        }
        for (bits, is) in [(0, Flag::Unknown), (1, Flag::No), (2, Flag::Yes), (3, Flag::Strongly)] {
            p[22] = bits << 2 | 0b1111_0011;
            assert_eq!(read_it(&p).unwrap().disturbed, is);
        }
        p[19] = 0x20;
        assert_eq!(read_it(&p), Err(Error::Gain));
        p[19] = 0;
        assert_eq!(read_it(&p[..59]), Err(Error::Length));
        assert_eq!(read_it(&[&p[..], &[0]].concat()), Err(Error::Length));
    }

    #[test]
    fn an_f10s_block_of_the_first_band_is_read_wherever_it_stands() {
        let block = |id: u8, gain: u16, flag: u8| {
            let mut b = [0xFF; 24];
            (b[0], b[1], b[2]) = (id, 0b1111_1100 | flag, 4);
            b[12..14].copy_from_slice(&[0x34, 0x12]);
            b[14..16].copy_from_slice(&gain.to_le_bytes());
            b
        };
        let read_it = |version: u8, count: u8, blocks: &[[u8; 24]]| {
            let p = [&[version, count, 0xFF, 0xFF], blocks.as_flattened()].concat();
            match read(&Frame { class: 0x0A, id: 0x38, payload: &p }) {
                Ok(Some(Message::Hardware(h))) => Ok(h),
                Err(e) => Err(e),
                other => panic!("{other:?}"),
            }
        };
        let (one, five) = (block(0, 5_000, 2), block(1, 8_192, 1));
        let is = Hardware { gain: 5_000, noise: 0x1234, antenna: Antenna::Open, disturbed: Flag::Yes };
        assert_eq!([read_it(0, 1, &[one]), read_it(0, 2, &[one, five]), read_it(0, 2, &[five, one])], [Ok(is); 3]);
        assert_eq!((read_it(0, 1, &[five]), read_it(0, 0, &[])), (Err(Error::Band), Err(Error::Band)));
        assert_eq!(read_it(0, 1, &[block(0, 8_192, 1)]), Err(Error::Gain));
        assert_eq!((read_it(1, 1, &[one]), read_it(0, 2, &[one]), read_it(0, 1, &[one, five])), (Err(Error::Version), Err(Error::Length), Err(Error::Length)));
        assert_eq!(read(&Frame { class: 0x0A, id: 0x38, payload: &[0; 3] }).unwrap_err(), Error::Length);
    }

    #[test]
    fn a_fix_is_a_position_from_satellites_that_the_module_stands_by() {
        let read_it = |kind: u8, flags: u8, more: u8| {
            let mut p = [0xFF; 16];
            (p[4], p[5], p[7]) = (kind, flags, more);
            match read(&Frame { class: 1, id: 3, payload: &p }) {
                Ok(Some(Message::Status(s))) => s,
                other => panic!("{other:?}"),
            }
        };
        assert_eq!((0..8).map(|k| read_it(k, 0xFF, 0).fix).collect::<Vec<_>>(), [false, false, true, true, true, false, false, false]);
        assert!(!read_it(3, 0xFE, 0).fix);
        for (bits, is) in [(0, Flag::Unknown), (1, Flag::No), (2, Flag::Yes), (3, Flag::Strongly)] {
            assert_eq!(read_it(3, 1, bits << 3 | 0b1110_0111).doubtful, is);
        }
        for len in [0, 15, 17] {
            assert_eq!(read(&Frame { class: 1, id: 3, payload: &[0; 17][..len] }).unwrap_err(), Error::Length);
        }
    }

    #[test]
    fn a_satellite_list_is_as_long_as_it_says() {
        let mut p = vec![0xFF; 8 + 24];
        (p[4], p[5]) = (1, 2);
        p[8..11].copy_from_slice(&[2, 99, 41]);
        p[16] = 0b1111_1101;
        p[20..23].copy_from_slice(&[0, 98, 17]);
        p[28] = 0b1111_1000;
        let f = |p: &[u8]| read(&Frame { class: 1, id: 0x35, payload: p }).map(|m| match m {
            Some(Message::Satellites(s)) => {
                assert_eq!(format!("{s:?}"), format!("Satellites({})", s.count()), "no satellite is printed");
                s.iter().collect::<Vec<_>>()
            }
            other => panic!("{other:?}"),
        });
        assert_eq!(f(&p), Ok(vec![Satellite { system: 2, carrier: 41, quality: 5 }, Satellite { system: 0, carrier: 17, quality: 0 }]));
        assert_eq!(f(&p[..31]), Err(Error::Length));
        assert_eq!(f(&p[..7]), Err(Error::Length));
        assert_eq!(f(&[&p[..], &[0]].concat()), Err(Error::Length));
        p[4] = 0;
        assert_eq!(f(&p), Err(Error::Version));
        assert!(matches!(read(&Frame { class: 1, id: 7, payload: &[] }), Ok(None)), "the message with the position is not read");
    }
}
