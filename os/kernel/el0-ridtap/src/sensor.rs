// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The bench sensor-ingest service (kernel feature `sensorsvc`, backlog I-1): the node's end of ONE simulated sensor unit's
//! channel, and the judgement of its records. One datagram a call. It is also compiled into `tools/build/htp-probe`, whose
//! tests run it against the simulated unit on a build host.
//!
//! ```text
//! datagram ─ htp_hs  ─▶ handshake with the enrolled key ─▶ a channel, used once its first record opens
//!          └ htp_rec ─▶ tag and window of the channel   ─▶ sensor_ingest::Ingest (size, rate, form, sensor, replay) ─▶ counts
//! ```
//!
//! The channel and its framing are `htp-noise`'s and the table is `os/rf/sensor-ingest`, both unchanged. Nothing but counts
//! leaves, and nothing here can make a unit do anything: the only bytes sent are the handshake's answer.
//!
//! **The limits are made up.** No unit exists and none was measured.

use hal::sensorsvc::*;
use htp_noise::entropy::{EntropyError, EntropySource};
use htp_noise::{htp_hs, htp_rec, HsReasm, NoiseErr, RecordRx, ResponderRandomness, ResponderStatic};
use sensor_ingest::{Body, Ingest, Limits, OpSet, Verdict};

pub const LIMITS: Limits = Limits { max_record: 320, rate_per_s: 50, burst: 20, heartbeat_limit_us: 3_000_000, max_time_uncertainty_us: 50_000 };
/// A handshake costs far more than a record: one each `HANDSHAKE_EVERY_US` over time, `HANDSHAKES` at once.
pub const HANDSHAKE_EVERY_US: u64 = 500_000;
pub const HANDSHAKES: u64 = 4;

/// Values no two calls share, from the secret the kernel drew for this start.
struct Fresh {
    secret: [u8; 32],
    n: u64,
}

impl EntropySource for Fresh {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        for part in out.chunks_mut(32) {
            self.n += 1;
            part.copy_from_slice(&boot_abi::kdf::hmac_sha256(&self.secret, &self.n.to_le_bytes())[..part.len()]);
        }
        Ok(())
    }
    fn health_check(&mut self) -> Result<(), EntropyError> {
        Ok(())
    }
}

struct Channel {
    rx: RecordRx,
    own: u32,
}

pub struct Service {
    node: ResponderStatic,
    unit: [u8; 32],
    fresh: Fresh,
    /// The handshake message being put together, and whose it is.
    parts: HsReasm,
    parts_of: u32,
    /// Handshakes that may still be computed now, in microseconds of `HANDSHAKE_EVERY_US`, as of `filled_us`.
    allowance_us: u64,
    filled_us: u64,
    /// The channel in use, and the last one opened whose first record has not come: a handshake that somebody recorded and
    /// sends again opens one too, but can never use it, and must not end the one in use.
    channel: Option<Channel>,
    opened: Option<Channel>,
    table: Ingest<1>,
    counts: Counts,
}

impl Service {
    pub fn new(s: &Setup, now_us: u64) -> Option<Service> {
        let mut table = Ingest::new(LIMITS).ok()?;
        table.enroll(0, s.key_ref, Some(s.measurement), now_us);
        Some(Service {
            node: ResponderStatic::from_seeds(&s.node[0], &s.node[1], &s.node[2]),
            unit: s.unit,
            fresh: Fresh { secret: s.fresh, n: 0 },
            parts: HsReasm::new(),
            parts_of: 0,
            allowance_us: HANDSHAKES * HANDSHAKE_EVERY_US,
            filled_us: now_us,
            channel: None,
            opened: None,
            table,
            counts: Counts::default(),
        })
    }

    /// One datagram at `now_us` of the node's clock; an empty one only lets the time move on. `reply` is called with each
    /// datagram to send back.
    pub fn on_datagram(&mut self, d: &[u8], now_us: u64, reply: impl FnMut(&[u8]) -> bool) {
        if d.len() > DATAGRAM_MAX {
            self.counts.add(NOT_OURS);
        } else if let Some((htp_hs::INIT, from, _, part)) = htp_hs::parse(d) {
            self.handshake(from, part, now_us, reply);
        } else if !d.is_empty() {
            self.record(d, now_us);
        }
        self.table.tick(now_us, |_| {});
    }

    fn handshake(&mut self, from: u32, part: &[u8], now_us: u64, reply: impl FnMut(&[u8]) -> bool) {
        if from != self.parts_of {
            self.parts.reset();
            self.parts_of = from;
        }
        match self.parts.feed(part) {
            Ok(None) => return,
            Ok(Some(_)) => {}
            Err(()) => {
                self.parts.reset();
                return self.counts.add(HANDSHAKE_REFUSED);
            }
        }
        self.allowance_us = (self.allowance_us + now_us.saturating_sub(self.filled_us)).min(HANDSHAKES * HANDSHAKE_EVERY_US);
        self.filled_us = self.filled_us.max(now_us);
        if self.allowance_us < HANDSHAKE_EVERY_US {
            self.counts.add(HANDSHAKE_OVER_RATE);
        } else {
            self.allowance_us -= HANDSHAKE_EVERY_US;
            match self.answer(from, reply) {
                Some(channel) => {
                    self.opened = Some(channel);
                    self.counts.add(CHANNELS);
                }
                None => self.counts.add(HANDSHAKE_REFUSED),
            }
        }
        self.parts.reset();
    }

    fn answer(&mut self, from: u32, reply: impl FnMut(&[u8]) -> bool) -> Option<Channel> {
        let asked = htp_noise::responder_read_msg1_with(&self.node, |key| boot_abi::kdf::ct_eq(key, &self.unit), self.parts.message()).ok()?;
        let random = ResponderRandomness::from_entropy(&mut self.fresh).ok()?;
        let index = self.fresh.fill_32().ok()?;
        let own = u32::from_le_bytes([index[0], index[1], index[2], index[3]]);
        let (answer, session) = htp_noise::responder_write_msg2(asked, &random, &[])?;
        htp_hs::chunk(htp_hs::RESPONSE, from, Some(own), answer.as_slice(), reply).then(|| Channel { rx: session.recv.into_record_rx(), own })
    }

    fn record(&mut self, d: &[u8], now_us: u64) {
        let mut plain = [0u8; htp_rec::BODY_MAX];
        let to = d.get(4..8).map(|i| u32::from_le_bytes([i[0], i[1], i[2], i[3]]));
        let in_use = self.channel.as_ref().is_some_and(|c| Some(c.own) == to);
        let Some(c) = (if in_use { &mut self.channel } else { &mut self.opened }).as_mut().filter(|c| Some(c.own) == to) else {
            return self.counts.add(NOT_OURS);
        };
        let n = match htp_rec::open_rx(&mut c.rx, c.own, d, &mut plain, (now_us / 1_000) as i64) {
            Ok((STREAM, n)) => n,
            Ok(_) => return self.counts.add(MALFORMED),
            Err(NoiseErr::AeadAuth) => {
                self.table.on_auth_failure(0);
                return self.counts.add(NOT_AUTHENTIC);
            }
            Err(NoiseErr::Replay | NoiseErr::Stale) => return self.counts.add(DATAGRAM_REPLAYED),
            Err(_) => return self.counts.add(NOT_OURS),
        };
        if !in_use {
            self.channel = self.opened.take();
        }
        match self.table.on_record(0, &plain[..n], now_us) {
            Verdict::Accepted(a) => {
                if matches!(a.record.body, Body::Observation(o) if o.identifying()) {
                    self.counts.add(IDENTIFYING);
                }
            }
            // counted by the table
            Verdict::Refused(_) => {}
        }
        plain[..n].fill(0);
    }

    pub fn counts(&mut self) -> Counts {
        let (s, c) = (self.table.stats(0), &mut self.counts.0);
        let cut = |v: u64| v.min(u32::MAX as u64) as u32;
        c[ACCEPTED] = cut(s.accepted);
        c[OVER_SIZE] = cut(s.over_size);
        c[OVER_RATE] = cut(s.over_rate);
        c[WRONG_SENSOR] = cut(s.wrong_sensor);
        c[REPLAYED] = cut(s.replayed);
        c[MISSING] = cut(s.missing);
        c[UNIT_RESTARTS] = s.restarts;
        c[CONDITIONS] = bits(self.table.conditions(0));
        c[HAPPENED] |= bits(self.table.take_events(0));
        let mut all = self.counts;
        all.0[MALFORMED] = all.0[MALFORMED].saturating_add(cut(s.malformed));
        all
    }
}

fn bits(s: OpSet) -> u32 {
    sensor_ingest::Op::ALL.iter().filter(|op| s.contains(**op)).fold(0, |b, op| b | 1 << op.id())
}
