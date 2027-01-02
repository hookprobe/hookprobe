// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Ship positions (U-3), aircraft positions (U-4), a navigation module's health (U-5), light aircraft and drones at 868 MHz
//! (A-2) and our own clients that keep dropping (H-2): the readers of `os/rf`, each fed by `CMD_EVENT` with its own source.
//! Senders, places and clients stay in the readers' tables, which a reset clears; counts leave.
//!
//! **The limits below are made up for the self-test.** No receiver, module or house was measured, and none is connected. What
//! is said here raises nothing: the alert and its wording are the kernel's rule path, which this does not touch.

use adsb_decoder::places::{self, Keeper, Placed};
use ais_decoder::track::{Limits, Setup as Together, Step};
use hal::ridtap::{Decoded, Source, CLIENT_JOINED, CLIENT_LEFT, CLIENT_LEN, CLIENT_OWN_DOING, CLIENT_TIME};
use navigation_health::{ubx, Health, Picture, Setup};
use radio_environment::{own_clients::{Change, Config, Watch}, Key};

const SENDERS: usize = 8;
const S: u64 = 1_000_000;

const fn together(max_knots10: u32) -> Together {
    Together { limits: Limits { max_knots10, place_error_m: 100 }, time_slack_ms: 1_000, forget_after_ms: 600_000, together_ms: 60_000 }
}
const NAV: Setup = Setup { gain: (3_000, 5_000), carrier_cdb: (3_500, 4_500), strongest: 4, hold_us: 5 * S, clear_us: 10 * S, max_gap_us: 3 * S, pair_us: S };

const OWN: Config = Config { back_within_ms: 30_000, window_ms: 300_000, windows: 12, learn: 3, times: 4, least: 8, usual_at_most: 10, own_doing_ms: 60_000 };
/// A made-up key. With a real source it is the one of `CMD_SETUP`.
const OWN_KEY: Key = Key::new(0x0123_4567_89AB_CDEF, 0x0F1E_2D3C_4B5A_6978);

struct Receivers {
    ships: ais_decoder::track::Tracker<SENDERS>,
    pairs: Keeper<SENDERS>,
    aircraft: adsb_decoder::track::Tracker<SENDERS>,
    line: ubx::Reader,
    health: Health,
    /// Messages the module reader refused although their checksum held.
    unread: u16,
    light: adsl_decoder::track::Tracker<SENDERS>,
    /// From the first event of a client on.
    own: Option<Watch>,
    d: Decoded,
}

/// Valid when `READY`; a reset clears both.
static mut RECEIVERS: core::mem::MaybeUninit<Receivers> = core::mem::MaybeUninit::uninit();
static mut READY: bool = false;

fn receivers() -> Option<&'static mut Receivers> {
    // SAFETY: one thread, one call at a time, and no reference is kept between two uses.
    unsafe {
        let p = &mut *core::ptr::addr_of_mut!(RECEIVERS);
        if !READY {
            p.write(Receivers {
                ships: ais_decoder::track::Tracker::new(together(1_000))?,
                pairs: Keeper::new(places::Setup { pair_within_ms: 10_000, forget_after_ms: 60_000 })?,
                aircraft: adsb_decoder::track::Tracker::new(together(20_000))?,
                line: ubx::Reader::new(),
                health: Health::new(NAV)?,
                unread: 0,
                light: adsl_decoder::track::Tracker::new(together(4_000))?,
                own: None,
                d: Decoded::default(),
            });
            READY = true;
        }
        Some(p.assume_init_mut())
    }
}

pub fn on(source: Source, event: &[u8], t_us: u64) {
    let Some(r) = receivers() else { return };
    match source {
        Source::ShipLine => r.ship(event, t_us / 1_000),
        Source::AirFrame => r.air(event, t_us / 1_000),
        Source::NavBytes => r.nav(event, t_us),
        Source::LightPacket => r.light(event, t_us / 1_000),
        Source::OwnClient => r.own_client(event, t_us / 1_000),
        _ => {}
    }
}

/// Nothing is set up by asking.
pub fn counts() -> Decoded {
    // SAFETY: as `receivers`.
    if unsafe { READY } { receivers().map(|r| r.d).unwrap_or_default() } else { Decoded::default() }
}

fn add(n: &mut u16) {
    *n = n.saturating_add(1);
}

fn cut(v: u64) -> u16 {
    v.min(u16::MAX as u64) as u16
}

impl Receivers {
    fn ship(&mut self, line: &[u8], at_ms: u64) {
        let Some(report) = ais_decoder::parse(line).ok().and_then(|l| ais_decoder::decode(&l).ok()) else { return add(&mut self.d.ship[1]) };
        if let Some(s) = report.sighting(at_ms) {
            add(&mut self.d.ship[0]);
            if matches!(self.ships.report(&s), Ok(Step::Implausible { .. })) {
                add(&mut self.d.ship[3]);
            }
            self.d.ship[2] = self.ships.senders() as u16;
        }
    }

    fn air(&mut self, frame: &[u8], at_ms: u64) {
        let Ok(squitter) = adsb_decoder::read(frame) else { return add(&mut self.d.air[1]) };
        add(&mut self.d.air[0]);
        if let Some(Placed::Place(place)) = self.pairs.frame(&squitter, at_ms) {
            add(&mut self.d.air[2]);
            if matches!(self.aircraft.report(&places::sighting(&squitter, place, at_ms)), Ok(adsb_decoder::track::Step::Implausible { .. })) {
                add(&mut self.d.air[3]);
            }
        }
    }

    fn light(&mut self, packet: &[u8], at_ms: u64) {
        let Ok(packet) = adsl_decoder::read(packet) else { return add(&mut self.d.light[1]) };
        add(&mut self.d.light[0]);
        if let Some(s) = packet.sighting(at_ms) {
            add(&mut self.d.light[2]);
            if matches!(self.light.report(&s), Ok(adsl_decoder::track::Step::Implausible { .. })) {
                add(&mut self.d.light[4]);
            }
            self.d.light[3] = self.light.senders() as u16;
        }
    }

    fn own_client(&mut self, event: &[u8], at_ms: u64) {
        let Ok([what, address @ ..]) = <&[u8; CLIENT_LEN]>::try_from(event) else { return };
        if self.own.is_none() {
            self.own = Watch::new(OWN, OWN_KEY, at_ms);
        }
        let Some(watch) = &mut self.own else { return };
        let (mut dropping, mut settled) = (self.d.own[4], self.d.own[5]);
        let say = |c: Change| match c {
            Change::Dropping(_) => add(&mut dropping),
            Change::Settled(_) => add(&mut settled),
        };
        match *what {
            CLIENT_JOINED => watch.joined(address, at_ms, say),
            CLIENT_LEFT => watch.left(address, at_ms, say),
            CLIENT_OWN_DOING => watch.own_doing(at_ms, say),
            CLIENT_TIME => watch.tick(at_ms, say),
            _ => return,
        }
        let s = watch.stats();
        self.d.own = [cut(s.joins), cut(s.leaves), cut(s.leaves_unknown), cut(s.returns), dropping, settled, watch.stands() as u16, cut(s.set_aside)];
    }

    fn nav(&mut self, bytes: &[u8], at_us: u64) {
        let (health, unread) = (&mut self.health, &mut self.unread);
        self.line.push(bytes, |f| match ubx::read(&f) {
            Ok(Some(m)) => {
                health.on(&m, at_us);
            }
            Ok(None) => {}
            Err(_) => add(unread),
        });
        let yes = |v: Option<bool>| v.map_or(0, |v| 1 + v as u16);
        let (picture, fix, antenna) = self.health.said();
        let picture = match picture {
            None => 0,
            Some(Picture::Usual) => 1,
            Some(Picture::BothFell) => 2,
            Some(Picture::GainFellCarrierRose) => 3,
            Some(Picture::Other) => 4,
        };
        let s = self.health.stats();
        self.d.nav = [cut(s.reports), cut(self.line.stats().bad_checksum).saturating_add(self.unread), cut(s.changes), picture, yes(fix), yes(antenna)];
    }
}
