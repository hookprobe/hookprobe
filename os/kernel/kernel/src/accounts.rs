// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The database of accounts of a cloud machine (ADR 0092, ADR 0095 A1, feature `accounts`): what the owner entered for it, and the connection
//! that the installed program with the right `Line` has to it.
//!
//! - **The setting** lies sealed on the data disk, in the place of the notes (`hal::lineset`, `hal::idnotes`), under a key from the machine's root
//!   secret. The program gets all of it but the address, each time a connection is open.
//! - **The connection** is the kernel's (`mcserve/line.rs`), to that one address. What moves over it is in `hal::appwire`.
//! - `GET /api/accounts/database` says what is set and how the connection is, and never the password. `POST` with `op=set` or `op=remove`
//!   asks for `owner_key`. Whoever changes one thing enters everything again, so that an open session alone cannot send the stored
//!   password to an address of its own.
//!
//! Nobody asks the program anything yet: the sign-in (`heqk-idweb`) is what will.
use crate::actionapi::{change, Ctx};
use crate::apps::Answer as Ran;
use crate::appsapi::Running;
use crate::clouddisk::{self, Place};
use crate::httpreq::form_get;
use crate::mcauth::Auth;
use crate::mcstate::JsonBuf;
use boot_abi::kdf::{hkdf_expand32, hkdf_extract};
use hal::appwire::{Called, Net, Now, Program, Wire};
use hal::gather::Gather;
use hal::idnotes::{Notes, Seal, COPY, NOTE, SECTORS};
use hal::lineset::{self, Form, Found, Kept, Setting, MAX_AUTHORITY};
use hal::pagestore::Medium;
use hal::wpaauth::wipe;
use hal::{appabi as abi, BlockErr};

macro_rules! kprint { ($($t:tt)*) => { arch_aarch64::_print(format_args!($($t)*)) }; }

/// Questions that wait, the longest one, and the longest answer: what the largest exchange memory of a program holds.
const QUESTIONS: usize = 8;
const QUESTION: usize = 5376;
const ROOM: usize = abi::IO_PAGES_MAX * 4096 / 2;
/// A certificate as the page sends it, with its two lines and a line end after each 64 letters.
const PEM: usize = MAX_AUTHORITY * 4 / 3 + 160;

pub const NOT_HERE: &str = "this machine has no place for it on its data disk";
pub const DISK: &str = "the disk did not answer, and it is not certain which setting stands there: enter it again";
const NOT_GONE: &str = "nothing is sent with it any more, but the disk did not answer: remove it again, or it is back after the next start";

impl Medium for Place {
    fn read(&self, lba: u64, out: &mut [u8]) -> Result<(), BlockErr> {
        let block = u32::try_from(lba).map_err(|_| BlockErr::OutOfRange)?;
        if self.get(block, out) { Ok(()) } else { Err(BlockErr::Io) }
    }
    fn write(&mut self, lba: u64, data: &[u8]) -> Result<(), BlockErr> {
        let block = u32::try_from(lba).map_err(|_| BlockErr::OutOfRange)?;
        if self.put(block, data) { Ok(()) } else { Err(BlockErr::Io) }
    }
    fn flush(&mut self) -> Result<(), BlockErr> {
        if clouddisk::programs_flush() { Ok(()) } else { Err(BlockErr::Io) }
    }
}

/// Closes the notes of this machine. As for the data of programs: the nonce is a keyed hash over the name and the data, so it repeats only for
/// the same note in the same place and version, whatever the random numbers are worth.
struct Key(crate::appsdata::Key);
impl Key {
    fn new(root: &[u8; 32]) -> Key {
        let prk = hkdf_extract(b"HQ-notes-v1", root);
        Key(crate::appsdata::Key { cipher: hkdf_expand32(&prk, b"cipher"), nonce: hkdf_expand32(&prk, b"nonce") })
    }
}
impl Seal for Key {
    fn seal(&self, named: &[u8], copy: &mut [u8; COPY]) -> bool {
        let (d, tail) = copy.split_at_mut(NOTE);
        self.0.close(named, d, tail)
    }
    fn open(&self, named: &[u8], copy: &mut [u8; COPY]) -> bool {
        let (d, tail) = copy.split_at_mut(NOTE);
        self.0.open(named, d, tail)
    }
}

struct Disk {
    dev: Gather<'static, Place>,
    key: Key,
}

struct Host {
    disk: Option<Disk>,
    notes: Notes,
    /// What the owner entered, as it stands on the disk.
    kept: Kept,
    /// Why there is none, when that is not because nobody entered one.
    lost: Option<&'static str>,
    wire: Wire<QUESTIONS, QUESTION, ROOM>,
    /// The package that runs, and the address of this machine: with another one the connection begins anew.
    program: Option<[u8; 32]>,
    own: [u8; 4],
    /// Where to: from the setting, if it may be reached from here.
    to: Option<([u8; 4], u16)>,
    /// The setting is another one, or gone.
    anew: bool,
}
static mut HOST: Host = Host { disk: None, notes: Notes::new(0), kept: Kept::new(), lost: None, wire: Wire::new(), program: None, own: [0; 4], to: None, anew: false };
static mut PAGE: [u8; COPY] = [0; COPY];

fn host() -> &'static mut Host {
    // SAFETY: core 0 only, and no function here calls another one that takes it
    unsafe { &mut *core::ptr::addr_of_mut!(HOST) }
}
fn page() -> &'static mut [u8; COPY] {
    // SAFETY: as in `host`
    unsafe { &mut *core::ptr::addr_of_mut!(PAGE) }
}

/// Read what the owner entered, once in a start.
pub fn bring_up() {
    static mut PIECE: [u8; COPY] = [0; COPY];
    let t = crate::clock::ticks();
    let h = host();
    let (Some(place), Some(mut root)) = (clouddisk::notes(), clouddisk::root_secret()) else {
        h.lost = Some(NOT_HERE);
        kprint!(" [ACCOUNTS] no data disk, no secret, or no place for the notes on it: no database of accounts\n");
        return;
    };
    let key = Key::new(&root);
    wipe(&mut root);
    // SAFETY: once, at the start, core 0; nothing else names it
    let Some(dev) = Gather::new(place, SECTORS, unsafe { &mut *core::ptr::addr_of_mut!(PIECE) }) else { return };
    let found = h.notes.look(&dev).and_then(|_| lineset::fetch(&h.notes, &dev, &key, &mut h.kept, page()));
    let said = match found {
        Ok(Found::Here) => "set",
        Ok(Found::Nothing) => "not set",
        Ok(Found::Damaged) => {
            h.lost = Some("what was set is damaged on the disk: enter it again");
            "damaged"
        }
        Err(_) => {
            h.lost = Some("the disk did not answer at the start of this machine");
            "the disk does not answer"
        }
    };
    // where nobody knows who has which place, nothing may be written
    h.disk = found.is_ok().then_some(Disk { dev, key });
    kprint!(" [ACCOUNTS] database of accounts: {}, {} ms\n", said, crate::clock::ticks().wrapping_sub(t) / (crate::clock::freq() / 1000).max(1));
}

struct Connector(Running);
impl Program for Connector {
    fn call(&mut self, cmd: u32, input: &[u8], out: &mut [u8]) -> Called {
        match self.0.call(cmd, input) {
            Ran::Out { bytes, more: false } if bytes <= out.len() => Called::Said(self.0.program.output(0, out)),
            Ran::NotNow => Called::NotNow,
            // what it goes on to say, or asks the disk for, belongs to no answer here
            _ => Called::Failed,
        }
    }
}

/// Do the next thing for the connection. `own`: the address of this machine. `clock`: seconds since 1970, once a time server has said it.
pub fn beat(now_ms: u64, clock: Option<u64>, own: [u8; 4], net: &mut impl Net) {
    static mut INPUT: [u8; ROOM] = [0; ROOM];
    let h = host();
    let nobody = &mut |_, _: Option<&[u8]>| {}; // nobody asks yet
    let program = crate::appsapi::line_program();
    let runs = program.as_ref().map(|p| p.1);
    if h.anew || h.program != runs || h.own != own {
        h.wire.stop(net, nobody);
        (h.anew, h.program, h.own) = (false, runs, own);
        h.to = h.kept.setting(&[own]).map(|s| (s.ip, s.port));
    }
    let (Some((program, _)), Some(_)) = (program, h.to) else { return };
    let most = program.program.in_max().min(ROOM);
    // SAFETY: as in `host`
    let input = unsafe { &mut *core::ptr::addr_of_mut!(INPUT) };
    // only a connection that begins needs them
    let mut random = [0; 32];
    let good = h.wire.line.is_ready() || clouddisk::random(&mut random);
    let now = Now { ms: now_ms, clock, random: good.then_some(random), setting: h.kept.for_program(), room: &mut input[..most] };
    h.wire.beat(now, net, &mut Connector(program), nobody);
    wipe(&mut random);
}

/// The one address that this machine opens a connection to for a program.
pub fn goes_to() -> Option<([u8; 4], u16)> {
    let h = host();
    h.to.filter(|_| h.program.is_some())
}

/// `GET /api/accounts/database`. What is entered is shown, but the password; of the authority its hash.
pub fn render(w: &mut JsonBuf) {
    use core::fmt::Write;
    let h = host();
    let s = h.kept.setting(&[]);
    w.raw(if s.is_some() { "{\"set\":true,\"address\":" } else { "{\"set\":false,\"address\":" });
    match &s {
        Some(s) => {
            let _ = write!(w, "\"{}.{}.{}.{}:{}\",\"name\":", s.ip[0], s.ip[1], s.ip[2], s.ip[3], s.port);
            w.string(s.given.name);
            w.raw(",\"user\":");
            w.string(s.given.user);
            w.raw(",\"authority_sha256\":\"");
            for b in boot_abi::sha256::digest(s.given.authority) {
                let _ = write!(w, "{:02x}", b);
            }
            w.raw("\"");
        }
        None => w.raw("null,\"name\":null,\"user\":null,\"authority_sha256\":null"),
    }
    let line = &h.wire.line;
    let (state, why) = match &s {
        None => ("none", h.lost),
        Some(_) if h.anew => ("opening", None),
        Some(_) if h.program.is_none() => ("waiting", Some("the program that makes the connection is not installed, or does not run")),
        Some(_) if h.to.is_none() => ("waiting", Some("the address is the one of this machine")),
        Some(_) if line.is_ready() => ("ready", None),
        Some(_) if line.is_shut() => ("waiting", Some(h.wire.why()).filter(|w| !w.is_empty())),
        Some(_) => ("opening", None),
    };
    let _ = write!(w, ",\"state\":\"{}\",\"why\":", state);
    match why {
        Some(why) => w.string(why),
        None => w.raw("null"),
    }
    w.raw(if h.program.is_some() { ",\"program\":true}" } else { ",\"program\":false}" });
}

/// `POST /api/accounts/database`. True: it is in the owner journal too, where a restart does not lose it.
pub fn submit(c: &Ctx, body: &[u8], auth: &mut Auth) -> Result<bool, &'static str> {
    let tag = change(c)?;
    let mut b = [0u8; 192];
    let set = match form_get(body, "op", &mut b) {
        Some("set") => true,
        Some("remove") => false,
        _ => return Err("op=set|remove required"),
    };
    if !auth.reauth_form(c.session, body, c.now_ms) {
        return Err("re-authentication failed");
    }
    let h = host();
    let disk = h.disk.as_mut().ok_or(h.lost.unwrap_or(NOT_HERE))?;
    let what = if set {
        // what is wrong with the setting that works changes nothing about it
        let new = entered(body, h.own)?;
        let once = lineset::store(&mut h.notes, &mut disk.dev, &disk.key, &new, page()).map_err(|_| DISK)?;
        if !once {
            kprint!(" [ACCOUNTS] the database is set; its former password may still stand, sealed, in the other copy on the disk\n");
        }
        h.kept.clear();
        h.kept.load(new.bytes());
        "database set"
    } else {
        let gone = lineset::remove(&mut h.notes, &mut disk.dev, &mut h.kept);
        h.anew = true;
        gone.map_err(|_| NOT_GONE)?;
        "database removed"
    };
    (h.anew, h.lost) = (true, None);
    kprint!(" [ACCOUNTS] owner: {}\n", what);
    Ok(crate::ownerapi::audit_artifact("accounts", 1, what.as_bytes(), tag, c.now_ms).is_some() && crate::ownerapi::persistent())
}

/// The setting from the page, in memory that wipes itself.
fn entered(body: &[u8], own: [u8; 4]) -> Result<Kept, &'static str> {
    let (mut a, mut n, mut u, mut p) = ([0u8; 32], [0u8; 192], [0u8; 192], [0u8; 192]);
    let (mut pem, mut der) = ([0u8; PEM], [0; MAX_AUTHORITY]);
    let mut kept = Kept::new();
    let own = [own];
    // a field that is missing or longer than its place is an empty one, and is refused under its name
    let form = Form {
        address: form_get(body, "address", &mut a).unwrap_or(""),
        name: form_get(body, "name", &mut n).unwrap_or(""),
        user: form_get(body, "user", &mut u).unwrap_or(""),
        password: form_get(body, "password", &mut p).unwrap_or(""),
        authority: form_get(body, "authority", &mut pem).unwrap_or(""),
    };
    let r = Setting::entered(&form, &mut der, &own).and_then(|s| kept.keep(&s, &own));
    wipe(&mut p);
    r.map(|()| kept).map_err(|w| w.why())
}
