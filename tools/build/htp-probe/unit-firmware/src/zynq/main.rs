// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! BENCH ONLY: the unit's main loop on the Cortex-A9 that QEMU emulates as machine `xilinx-zynq-a9`. The keys are TEST keys
//! that are public in this repository, the random numbers are made up, the measurements are invented, and the link to the
//! node is a serial line. It says nothing about a board.
#![no_std]
#![no_main]

mod hw;
#[cfg(feature = "zynq-update")]
#[allow(dead_code)]
mod scenes;
#[cfg(feature = "zynq-update")]
#[allow(dead_code)]
mod signed;
#[cfg(feature = "zynq-update")]
mod slots;
mod test_keys;

use boot_abi::kdf::hmac_sha256;
use hw::{Kept, Uart};
use htp_noise::entropy::{EntropyError, EntropySource};
use htp_noise::{KeyPair, ResponderPub};
use sensor_ingest::{Detail, Health, Observation, OpSet, Reason, Unit, UpdateStatus};
use sensor_unit::{Action, Firmware, Tables};
use test_keys::{IMAGE_STREAM, KEY_REF, MEASUREMENT, NODE, STREAM, UNIT_SEED};
use unit_firmware::{frame, Board, Main, Mark, Setup, DATAGRAM_MAX};

const MS: u64 = 1_000;

struct Bench {
    boot: u32,
    drawn: u64,
    line: frame::Receiver<DATAGRAM_MAX>,
    acquired_us: u64,
    began: u64,
    shown: bool,
    #[cfg(feature = "zynq-update")]
    slots: slots::Slots<&'static mut [u8; slots::SIZE]>,
}

/// NOT random: a fixed secret, the boot and a count. QEMU's board has no source of random numbers.
impl EntropySource for Bench {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        for part in out.chunks_mut(32) {
            self.drawn += 1;
            let mut of = [0u8; 12];
            of[..4].copy_from_slice(&self.boot.to_le_bytes());
            of[4..].copy_from_slice(&self.drawn.to_le_bytes());
            part.copy_from_slice(&hmac_sha256(b"bench only, not random", &of)[..part.len()]);
        }
        Ok(())
    }
    fn health_check(&mut self) -> Result<(), EntropyError> {
        Ok(())
    }
}

impl Board for Bench {
    fn now_us(&mut self) -> u64 {
        hw::now_us()
    }
    fn send(&mut self, datagram: &[u8]) {
        frame::send(datagram, |b| Uart::Node.put(b));
    }
    fn receive(&mut self, into: &mut [u8]) -> Option<usize> {
        while let Some(b) = Uart::Node.get() {
            if let Some(d) = self.line.byte(b) {
                let to = into.get_mut(..d.len())?;
                to.copy_from_slice(d);
                return Some(d.len());
            }
        }
        None
    }
    /// A burst every 5 ms.
    fn acquire(&mut self, mut take: impl FnMut(u64, &Observation<'_>)) {
        let now = hw::now_us();
        if now - self.acquired_us >= 5 * MS {
            self.acquired_us = now;
            let detail = Detail::Burst { offset_us: 0, duration_us: 400 };
            take(now, &Observation { gain: 1, uncertainty_cdb: 200, centre_khz: 868_300, width_khz: 600, window_us: 5_000, value_cdb: -7_000, unit: Unit::CentiDbfs, detail });
        }
    }
    fn apply(&mut self, action: Action) {
        // the bench's self-test hangs, which is how a hang is tried
        if action == Action::SelfTest {
            let from = hw::now_us();
            while hw::now_us() - from < 2 * TURN_US {}
        }
    }
    #[cfg(feature = "zynq-update")]
    fn image_begin(&mut self, version_counter: u32, length: u32) -> Option<UpdateStatus> {
        self.slots.begin(version_counter, length)
    }
    #[cfg(feature = "zynq-update")]
    fn image_write(&mut self, offset: u32, bytes: &[u8]) -> bool {
        self.slots.write(offset, bytes)
    }
    #[cfg(feature = "zynq-update")]
    fn image_end(&mut self, version_counter: u32) -> Option<UpdateStatus> {
        self.slots.end(version_counter)
    }
    #[cfg(feature = "zynq-update")]
    fn linked(&mut self) -> Option<UpdateStatus> {
        self.slots.linked()
    }
    /// QEMU's board does not restart when its watchdog runs out, so there is none here: `main` starts again instead.
    fn feed_watchdog(&mut self) {}

    fn mark(&mut self, m: Mark) {
        let now = hw::instructions();
        match m {
            Mark::Call | Mark::Answer | Mark::Seal(_) => self.began = hw::instructions(),
            Mark::Called => hw::say("instructions_call", now - self.began),
            Mark::Opened => {
                hw::say("instructions_answer", now - self.began);
                hw::say("stack_running", hw::stack_used());
            }
            // the length the earlier measurement used: a list of twelve bursts
            Mark::Sealed(256) if !self.shown => {
                self.shown = true;
                hw::say("instructions_seal_256", now - self.began);
            }
            Mark::Sealed(_) => {}
        }
    }
}

const TURN_US: u64 = 200 * MS;

fn setup(version_counter: u32) -> Option<Setup> {
    let (x, k) = NODE.split_first_chunk::<32>()?;
    Some(Setup {
        key: KeyPair::from_seed(ed25519_compact::Seed::new(UNIT_SEED)),
        node: ResponderPub::from_provisioned(*x, k)?,
        stream: STREAM,
        image_stream: IMAGE_STREAM,
        image: image_fetch::Config { block: 1024, answer_within_us: 100 * MS, tries: 5, gap_us: 10 * MS },
        telemetry: sensor_unit::Config {
            key_ref: KEY_REF,
            max_record: 320,
            rate_per_s: 400,
            burst: 20,
            heartbeat_period_us: 50 * MS,
            health_period_us: 500 * MS,
            bursts_per_record: 12,
        },
        firmware: Firmware { version: 1, version_counter, measurement: MEASUREMENT },
        tables: Tables { band_plans: 1, gain_modes: 1, max_round_trip_us: 100_000, drift_ppm: 100 },
        clock: evidence_time::Config { drift_ppm: 100, max_resync_step_us: evidence_time::UNBOUNDED, limit_us: 50_000 },
        link: unit_link::Config {
            answer_within_us: 300 * MS,
            first_wait_us: 50 * MS,
            longest_wait_us: 400 * MS,
            silence_us: 250 * MS,
            renew_after_us: 0,
        },
        turn_within_us: TURN_US,
    })
}

/// `report`: what the first stage has to say to the node.
fn build(kept: Kept, version_counter: u32, report: Option<UpdateStatus>) -> Option<Main<64>> {
    let mut unit = Main::new(setup(version_counter)?, kept.boot, kept.reason, hw::now_us())?;
    unit.unit_mut().set_health(Health { conditions: OpSet::EMPTY, temperature_dc: 400, band_plan: 0, gain_mode: 0 });
    if let Some(report) = report {
        unit.unit_mut().set_update(report);
    }
    Some(unit)
}

/// The slots, and which image they say this start is of. It is not run: this program goes on and says it is that image.
#[cfg(feature = "zynq-update")]
#[inline(never)]
fn first_stage(kept: Kept) -> Option<(slots::Slots<&'static mut [u8; slots::SIZE]>, u32, Option<UpdateStatus>)> {
    let mut slots = slots::Slots::new(hw::lasting()?);
    if kept.reason == Reason::PowerOn {
        slots.factory(1);
    }
    let began = hw::instructions();
    let chosen = slots.start();
    hw::say("instructions_first_stage", hw::instructions() - began);
    hw::say("stack_first_stage", hw::stack_used());
    let sensor_update::Start::Slot { slot, version_counter, on_trial } = chosen.start else { return None };
    hw::say("image", version_counter.into());
    hw::say("slot", slot.into());
    hw::say("on_trial", on_trial.into());
    Some((slots, version_counter, chosen.report))
}

fn main(kept: Kept) -> Reason {
    hw::say("boot", kept.boot.into());
    hw::sizes();
    #[cfg(not(feature = "zynq-update"))]
    let (version_counter, report) = (1, None);
    #[cfg(feature = "zynq-update")]
    let (slots, version_counter, report) = match first_stage(kept) {
        Some(chosen) => chosen,
        None => {
            hw::say("recovery", 1);
            return Reason::Fault;
        }
    };
    let mut board = Bench { boot: kept.boot, drawn: 0, line: frame::Receiver::new(), acquired_us: 0, began: 0, shown: false,
        #[cfg(feature = "zynq-update")]
        slots,
    };
    let Some(unit) = hw::settle(|| build(kept, version_counter, report)) else {
        hw::say("bad_setup", 1);
        return Reason::Fault;
    };
    // what starting up takes and what running takes are two figures
    hw::say("stack_start", hw::stack_used());
    hw::repaint_stack();
    loop {
        if let Some(reason) = unit.turn(&mut board) {
            let l = unit.link().stats();
            hw::say("calls", l.asked.into());
            hw::say("calls_unanswered", l.unanswered.into());
            hw::say("channels", l.opened.into());
            hw::say("datagrams_refused", l.refused.into());
            hw::say("stack_running", hw::stack_used());
            return reason;
        }
    }
}
