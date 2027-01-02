// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The main loop of a sensor unit's firmware, with everything that is hardware behind [`Board`] (backlog B-2, a skeleton).
//!
//! ```text
//! each turn:  step the link ─▶ take one datagram ─▶ acquire ─▶ seal and send what is due, records before requests ─▶ feed the watchdog, if all was in time
//! ```
//!
//! The parts are used as they are: telemetry, `os/rf/sensor-unit`; link and watchdog policy, `os/rf/unit-link`; clock,
//! `os/rf/evidence-time`; the bytes of an update, `os/rf/image-fetch`; channel, `os/kernel/htp-noise`. Nothing of a protocol is written again here.
//!
//! The deep paths are kept out of each other's stack frames (`#[inline(never)]`): merged into one they need far more stack.
//!
//! No heap and no `unsafe` in this library. It holds no key of its own, and of an update it knows only that the bytes are
//! those that were offered: whether they are genuine is for [`first`], at the next start.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod first;
pub mod frame;

use boot_abi::sha256::Hasher;
use evidence_time::{Clock, Reading, Source};
use htp_noise::entropy::EntropySource;
use image_fetch::{Fetch, Image};
use htp_noise::{htp_hs, htp_rec, HsReasm, InitiatorPending, InitiatorRandomness, KeyPair, RecordRx, RecordTx, RekeyPolicy, ResponderPub};
use sensor_ingest::{Observation, Reason, TimeSource, UnitTime, UpdateState, UpdateStatus, MAX_RECORD};
use sensor_unit::{Action, Firmware, Poll, Tables, Unit};
use unit_link::{Link, Step, Watch};

/// The longest datagram in either direction: a part of a handshake, or a block of an image in its record.
pub const DATAGRAM_MAX: usize = {
    let handshake = htp_hs::EXTRA + htp_noise::HS_DGRAM_MAX;
    let block = htp_rec::OVERHEAD + image_fetch::HEADER_LEN + image_fetch::MAX_BLOCK;
    if handshake > block {
        handshake
    } else {
        block
    }
};

/// What is measured on a bench.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    /// The first message of a handshake is about to be computed, and has been.
    Call,
    Called,
    /// The node's answer is whole and about to be checked, and the channel is open.
    Answer,
    Opened,
    /// A record of this many bytes is about to be sealed, and has been.
    Seal(usize),
    Sealed(usize),
}

/// The hardware. Every call is bounded work.
pub trait Board: EntropySource {
    /// Monotonic microseconds since the unit started.
    fn now_us(&mut self) -> u64;
    fn send(&mut self, datagram: &[u8]);
    /// A whole datagram that arrived, if there is one. A longer one than `into` is dropped.
    fn receive(&mut self, into: &mut [u8]) -> Option<usize>;
    /// What the receiver has measured since the last call, at most a fixed number.
    fn acquire(&mut self, take: impl FnMut(u64, &Observation<'_>));
    /// A command the unit took. A restart, a time answer and an offered image do not come here.
    fn apply(&mut self, action: Action);
    /// An image is on offer. [`UpdateState::Offered`]: there is a slot with room for it, what has to be stored before its
    /// first byte is stored, and it may come. Any other state is what the node is told instead. A board without slots: `None`.
    fn image_begin(&mut self, _version_counter: u32, _length: u32) -> Option<UpdateStatus> {
        None
    }
    /// The next bytes of it, in order. `false`: they could not be written, and the image is given up.
    fn image_write(&mut self, _offset: u32, _bytes: &[u8]) -> bool {
        false
    }
    /// All of it was written, and it is the one that was offered. What the node is told.
    fn image_end(&mut self, _version_counter: u32) -> Option<UpdateStatus> {
        None
    }
    /// The channel is open, so a handshake was completed. A board that runs an image on trial tests itself and keeps it or
    /// gives it up here. What the node is told.
    fn linked(&mut self) -> Option<UpdateStatus> {
        None
    }
    fn feed_watchdog(&mut self);
    fn mark(&mut self, _: Mark) {}
}

/// Who the unit is and what it works to. No value has a default.
pub struct Setup {
    pub key: KeyPair,
    /// The node's public keys, given to the unit when it is enrolled.
    pub node: ResponderPub,
    /// The stream of the channel the records and commands travel in.
    pub stream: u8,
    /// The stream an update image comes in. Not [`Setup::stream`].
    pub image_stream: u8,
    pub image: image_fetch::Config,
    pub telemetry: sensor_unit::Config,
    pub firmware: Firmware,
    pub tables: Tables,
    pub clock: evidence_time::Config,
    pub link: unit_link::Config,
    /// Each part of a turn has to come round within this.
    pub turn_within_us: u64,
}

struct Call {
    pending: InitiatorPending,
    index: u32,
    parts: HsReasm,
}

/// An image on its way.
struct Coming {
    fetch: Fetch,
    version_counter: u32,
    hash: Hasher,
}

struct Channel {
    tx: RecordTx,
    rx: RecordRx,
    own: u32,
    node: u32,
}

const LISTEN: usize = 0;
const ACQUIRE: usize = 1;
const SEND: usize = 2;

pub struct Main<const N: usize> {
    setup: Setup,
    unit: Unit<N>,
    link: Link,
    clock: Clock,
    watch: Watch<3>,
    call: Option<Call>,
    channel: Option<Channel>,
    coming: Option<Coming>,
}

impl<const N: usize> Main<N> {
    /// `None`: a value of the set-up cannot work.
    pub fn new(setup: Setup, boot: u32, reason: Reason, now_us: u64) -> Option<Self> {
        if setup.stream == setup.image_stream {
            return None;
        }
        Some(Main {
            unit: Unit::new(setup.telemetry, setup.firmware, boot, reason, now_us).ok()?,
            link: Link::new(setup.link)?,
            clock: Clock::new(setup.clock).ok()?,
            watch: Watch::new([setup.turn_within_us; 3], now_us),
            call: None,
            channel: None,
            coming: None,
            setup,
        })
    }

    pub fn unit(&self) -> &Unit<N> {
        &self.unit
    }
    pub fn unit_mut(&mut self) -> &mut Unit<N> {
        &mut self.unit
    }
    pub fn link(&self) -> &Link {
        &self.link
    }

    /// One turn. `Some`: the unit has to start again, and this is the reason its next boot report gives.
    pub fn turn(&mut self, board: &mut impl Board) -> Option<Reason> {
        let mut lot = [0u8; 4];
        // the lot only spreads calls in time: without one the longest wait is taken
        let lot = board.fill(&mut lot).map_or(u32::MAX, |()| u32::from_le_bytes(lot));
        match self.link.step(board.now_us(), lot) {
            Step::Ask => self.ask(board, lot),
            Step::Closed(_) => self.close(),
            Step::Nothing => {}
        }
        if !self.link.asking() {
            self.call = None;
        }

        let mut datagram = [0u8; DATAGRAM_MAX];
        if let Some(n) = board.receive(&mut datagram) {
            if self.datagram(board, &datagram[..n]) == Some(Action::Restart) {
                self.close();
                return Some(Reason::Commanded);
            }
        }
        self.watch.done(LISTEN, board.now_us());

        let (unit, clock) = (&mut self.unit, &self.clock);
        board.acquire(|at_us, seen| {
            unit.observe(stated(clock, at_us), seen);
        });
        self.watch.done(ACQUIRE, board.now_us());

        if !self.send(board) {
            self.close();
            return Some(Reason::Fault);
        }
        let now = board.now_us();
        self.watch.done(SEND, now);
        if self.watch.may_feed(now) {
            board.feed_watchdog();
            return None;
        }
        // the hardware would restart a unit that is no longer fed; ending here leaves it the same reason
        self.close();
        Some(Reason::Watchdog)
    }

    fn close(&mut self) {
        if let Some(mut c) = self.channel.take() {
            c.tx.wipe();
            c.rx.wipe();
        }
        self.call = None;
        self.unit.link_down();
        if let Some(c) = &mut self.coming {
            c.fetch.link_down();
        }
    }

    fn ask(&mut self, board: &mut impl Board, lot: u32) {
        board.mark(Mark::Call);
        let begun = self.begin(board);
        board.mark(Mark::Called);
        match begun {
            Some(call) => self.call = Some(call),
            None => self.link.failed(board.now_us(), lot),
        }
    }

    #[inline(never)]
    fn begin(&self, board: &mut impl Board) -> Option<Call> {
        let random = InitiatorRandomness::from_entropy(board).ok()?;
        let mut index = [0u8; 4];
        board.fill(&mut index).ok()?;
        let index = u32::from_le_bytes(index);
        let (message, pending) = htp_noise::initiator_write_msg1(&self.setup.key, &self.setup.node, &random, &[])?;
        htp_hs::chunk(htp_hs::INIT, index, None, message.as_slice(), |d| {
            board.send(d);
            true
        })
        .then(|| Call { pending, index, parts: HsReasm::new() })
    }

    /// What came over the wire. Anything that is not the answer to the call under way or an authentic record of the open
    /// channel is counted and changes nothing: anybody on the wire can send it.
    #[inline(never)]
    fn datagram(&mut self, board: &mut impl Board, d: &[u8]) -> Option<Action> {
        if let Some((htp_hs::RESPONSE, to, Some(node), part)) = htp_hs::parse(d) {
            if !self.answer(board, to, node, part) {
                self.link.refused();
            }
            return None;
        }
        let now = board.now_us();
        let mut plain = [0u8; htp_rec::BODY_MAX];
        let opened = self.channel.as_mut().and_then(|c| htp_rec::open_rx(&mut c.rx, c.own, d, &mut plain, ms(now)).ok());
        let Some((stream, n)) = opened else {
            self.link.refused();
            return None;
        };
        self.link.heard(now);
        if stream == self.setup.image_stream {
            self.image(board, &plain[..n]);
            return None;
        }
        if stream != self.setup.stream {
            return None;
        }
        match self.unit.on_command(&self.setup.tables, &plain[..n], now).ok()? {
            Action::SetTime(fix) => {
                let source = match fix.source {
                    TimeSource::None => Source::None,
                    TimeSource::Rtc => Source::Rtc,
                    TimeSource::Sntp => Source::Sntp,
                    TimeSource::Ptp => Source::Ptp,
                    TimeSource::Gnss => Source::Gnss,
                    TimeSource::Owner => Source::Owner,
                    TimeSource::Node => Source::Node,
                };
                // a fix that is no better than what the clock has is not taken, and that is no fault
                let _ = self.clock.offer(
                    fix.mono_us,
                    Reading { wall_us: fix.wall_us, uncertainty_us: fix.uncertainty_us.into(), source, authenticated: true },
                );
                None
            }
            Action::Restart => Some(Action::Restart),
            Action::ConsiderUpdate { version_counter, length, measurement } => {
                self.offered(board, version_counter, Image { length, measurement });
                None
            }
            action => {
                board.apply(action);
                None
            }
        }
    }

    /// The offer of the image that is coming already changes nothing; that of another one takes its place.
    fn offered(&mut self, board: &mut impl Board, version_counter: u32, image: Image) {
        if self.coming.as_ref().is_some_and(|c| c.version_counter == version_counter && *c.fetch.image() == image) {
            return;
        }
        self.coming = None;
        let Some(fetch) = Fetch::new(self.setup.image, image) else { return };
        let Some(status) = board.image_begin(version_counter, image.length) else { return };
        self.unit.set_update(status);
        if status.state == UpdateState::Offered {
            self.coming = Some(Coming { fetch, version_counter, hash: Hasher::new() });
        }
    }

    /// A datagram of the image stream.
    fn image(&mut self, board: &mut impl Board, d: &[u8]) {
        let Some(c) = &mut self.coming else { return };
        let Ok(block) = c.fetch.on_block(d) else { return };
        if !board.image_write(block.offset, block.bytes) {
            self.coming = None;
            return;
        }
        c.hash.update(block.bytes);
        if !block.last {
            return;
        }
        let Some(c) = self.coming.take() else { return };
        if c.hash.finish() == c.fetch.image().measurement {
            if let Some(status) = board.image_end(c.version_counter) {
                self.unit.set_update(status);
            }
        }
    }

    /// Part of an answer to the call under way. `false`: it is none, or it does not prove the node.
    #[inline(never)]
    fn answer(&mut self, board: &mut impl Board, to: u32, node: u32, part: &[u8]) -> bool {
        let Some(call) = self.call.as_mut().filter(|c| c.index == to) else { return false };
        match call.parts.feed(part) {
            Ok(None) => return true,
            Ok(Some(_)) => {}
            Err(()) => {
                call.parts.reset();
                return false;
            }
        }
        board.mark(Mark::Answer);
        let Ok((mut session, _)) = htp_noise::initiator_try_msg2(&call.pending, call.parts.message()) else {
            // somebody else's: the call stays open for the genuine answer
            call.parts.reset();
            return false;
        };
        let now = board.now_us();
        if !self.link.answered(now) {
            session.wipe();
            return false;
        }
        let rx = session.recv.into_record_rx();
        session.recv.wipe();
        self.channel = Some(Channel { tx: RecordTx::new(session.send, ms(now), RekeyPolicy::DEFAULT), rx, own: to, node });
        self.call = None;
        self.unit.link_up();
        // the node may have started again, and its own clock with it
        self.clock.forget_node_time();
        board.mark(Mark::Opened);
        if let Some(status) = board.linked() {
            self.unit.set_update(status);
        }
        true
    }

    /// `false`: the channel cannot seal any more.
    #[inline(never)]
    fn send(&mut self, board: &mut impl Board) -> bool {
        let Some(c) = &mut self.channel else { return true };
        let (mut record, mut sealed) = ([0u8; MAX_RECORD], [0u8; MAX_RECORD + htp_rec::OVERHEAD]);
        // the unit's own rate ends this
        loop {
            let now = board.now_us();
            let Poll::Record { len, .. } = self.unit.poll(stated(&self.clock, now), &mut record) else { break };
            board.mark(Mark::Seal(len));
            let n = htp_rec::seal_tx(&mut c.tx, c.node, self.setup.stream, &record[..len], &mut sealed, ms(now));
            board.mark(Mark::Sealed(len));
            let Some(n) = n else { return false };
            board.send(&sealed[..n]);
        }
        let now = board.now_us();
        match self.coming.as_mut().map(|i| i.fetch.step(now)) {
            Some(image_fetch::Step::Ask(request)) => {
                let Some(n) = htp_rec::seal_tx(&mut c.tx, c.node, self.setup.image_stream, &request, &mut sealed, ms(now)) else { return false };
                board.send(&sealed[..n]);
            }
            Some(image_fetch::Step::Failed) => self.coming = None,
            Some(image_fetch::Step::Nothing) | None => {}
        }
        true
    }
}

fn ms(us: u64) -> i64 {
    (us / 1_000) as i64
}

/// The time as a record states it.
fn stated(clock: &Clock, mono_us: u64) -> UnitTime {
    let s = clock.stamp(mono_us, 0);
    let source = match s.source {
        Source::None => TimeSource::None,
        Source::Rtc => TimeSource::Rtc,
        Source::Sntp => TimeSource::Sntp,
        Source::Ptp => TimeSource::Ptp,
        Source::Gnss => TimeSource::Gnss,
        Source::Owner => TimeSource::Owner,
        Source::Node => TimeSource::Node,
    };
    // the record keeps the top value for "no bound"
    let uncertainty_us = u32::try_from(s.uncertainty_us).ok().filter(|u| *u != u32::MAX);
    UnitTime { mono_us, wall_us: s.wall_us, uncertainty_us, source }
}
