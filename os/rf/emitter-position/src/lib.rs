// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
//! Where an emitter is, from the times at which several receivers heard the same burst.
//!
//! Receive-only arithmetic. It answers with an area, not a point, and the area comes
//! with a promise: **if** every receiver's time lies inside the interval it stated, every
//! receiver is where it says within its stated bound, every receiver timed the direct
//! path, and the emitter is inside the searched area and height range, **then** the
//! emitter is inside the area returned. When no such area can be given, none is.
//!
//! # How
//!
//! A burst reaches receiver *i* after travelling the distance *d*ᵢ. Nobody knows when it
//! was sent, but that time is the same for all receivers, so the difference of two
//! arrival times fixes the difference of two distances: *d*ᵢ − *d*ⱼ = *c* (*t*ᵢ − *t*ⱼ).
//! Each time is an interval, so each difference is a window.
//!
//! The searched area is cut into four, and each quarter into four again. For a cell, the
//! nearest and the farthest it can be from each receiver are exact arithmetic on whole
//! numbers, over the whole height range. A cell is thrown away only when, for some pair
//! of receivers, no point of it can have a distance difference inside the pair's window.
//! A cell that holds the emitter is therefore never thrown away, at any depth, and the
//! box round the cells that are left holds the emitter. The test is cautious: it keeps
//! cells it could have thrown away, never the reverse.
//!
//! # What it refuses
//!
//! - Fewer than three receivers: two give a curve that runs out of any area.
//! - Cells left at the edge of the searched area: the answer would be the caller's own
//!   assumption about the area, dressed as a measurement.
//! - A box wider than the caller's limit.
//! - No cell left ([`Outcome::Inconsistent`]): the times cannot come from one emitter in
//!   that area and height range within the stated bounds. A reflection, two emitters
//!   taken for one, or a bound stated too small all end here, or in a wrong area: the
//!   arithmetic cannot tell which.
//!
//! # Limits
//!
//! - Times known to ±1 µs at each of two receivers leave their distance difference known
//!   to ±600 m. The area is as good as the clocks, and no better.
//! - Signal levels are not used. A level turns into a distance only through a model of
//!   the path, and no bound on that model holds without measuring the site.
//! - A reflected path arrives late. Nothing here detects it.
//! - Which arrivals belong to one burst has to be said first. [`pair`] says which *can*
//!   be one burst and gives only the groups that leave no choice; it cannot say that a
//!   group *is* one burst.
//! - Tested on made-up scenes only. No receiver, no clock and no emitter was measured.
//!
//! Whole numbers only; no heap; no floating point.

pub mod pair;

#[cfg(test)]
mod tests;

/// The speed of light in vacuum, metres per second. Exact: it defines the metre.
pub const LIGHT_M_PER_S: u64 = 299_792_458;
/// The most receivers one burst is located from.
pub const MAX_RECEIVERS: usize = 8;
/// The largest coordinate taken, millimetres either side of the origin: 10 000 km.
pub const MAX_COORD_MM: i64 = 10_000_000_000;
/// The deepest the area is cut: a cell is then the area's side over 2 to this power.
pub const MAX_DEPTH: u8 = 24;
/// The most a signal may be said to travel slower than light, parts per million.
pub const MAX_SLOWER_PPM: u32 = 100_000;

/// A receiver and the time it heard the burst.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Receiver {
    /// Where its antenna is, millimetres in a flat local frame.
    pub x_mm: i64,
    pub y_mm: i64,
    /// Its height in the same frame.
    pub z_mm: i64,
    /// How far the antenna may be from that place, millimetres.
    pub position_bound_mm: u32,
    /// The burst arrived no earlier than this, nanoseconds of common time.
    pub earliest_ns: u64,
    /// And no later than this.
    pub latest_ns: u64,
}

/// What is searched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scene {
    /// The area, millimetres in the receivers' frame.
    pub x_min_mm: i64,
    pub x_max_mm: i64,
    pub y_min_mm: i64,
    pub y_max_mm: i64,
    /// The lowest and the highest the emitter may be.
    pub z_min_mm: i64,
    pub z_max_mm: i64,
    /// How much slower than light the signal may travel on any path, parts per million.
    /// Air slows it a little; the figure is the caller's allowance, not measured here.
    pub slower_ppm: u32,
}

/// When to stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// The deepest the area is cut, at most [`MAX_DEPTH`].
    pub max_depth: u8,
    /// Cells are not cut once both their sides are this small, millimetres.
    pub min_cell_mm: u64,
    /// An area wider than this, either way, is not given.
    pub max_extent_mm: u64,
}

/// The area the emitter lies in, if the conditions at the top of this file hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Area {
    pub x_min_mm: i64,
    pub x_max_mm: i64,
    pub y_min_mm: i64,
    pub y_max_mm: i64,
    /// How many times the searched area was cut to get it.
    pub depth: u8,
    /// How many cells were left at that depth.
    pub cells: u32,
}

impl Area {
    pub fn x_extent_mm(&self) -> u64 {
        self.x_max_mm.abs_diff(self.x_min_mm)
    }

    pub fn y_extent_mm(&self) -> u64 {
        self.y_max_mm.abs_diff(self.y_min_mm)
    }

    /// Whether a place is inside it, edges included.
    pub fn contains(&self, x_mm: i64, y_mm: i64) -> bool {
        self.x_min_mm <= x_mm && x_mm <= self.x_max_mm && self.y_min_mm <= y_mm && y_mm <= self.y_max_mm
    }
}

/// Why no area is given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// Fewer than three receivers.
    TooFewReceivers,
    /// Cells are left at the edge of the searched area.
    ReachesEdge,
    /// The box round the cells left is wider than the limit.
    TooWide { x_extent_mm: u64, y_extent_mm: u64 },
}

/// The answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The emitter is in this area, if the stated bounds hold.
    Within(Area),
    /// No area can be given.
    NoBound(Why),
    /// No place in the searched area and height range fits the times within their bounds.
    Inconsistent,
}

/// Why the input was refused before any arithmetic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// More than [`MAX_RECEIVERS`].
    TooManyReceivers,
    /// A receiver's earliest time is after its latest.
    TimesOutOfOrder,
    /// A coordinate is beyond [`MAX_COORD_MM`].
    CoordinateOutOfRange,
    /// The area or the height range is empty or inside out.
    EmptyScene,
    /// `slower_ppm` is beyond [`MAX_SLOWER_PPM`].
    SlowerOutOfRange,
    /// `max_depth` is beyond [`MAX_DEPTH`].
    DepthOutOfRange,
    /// Fewer than four cells of room: the area cannot be cut once.
    NoRoom,
}

/// The window a pair's distance difference lies in, millimetres, before the allowance for
/// a signal slower than light.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Window {
    low_mm: i128,
    high_mm: i128,
}

/// `a / b` rounded down, for a positive `b`.
fn div_floor(a: i128, b: i128) -> i128 {
    a.div_euclid(b)
}

/// `a / b` rounded up, for a positive `b`.
fn div_ceil(a: i128, b: i128) -> i128 {
    -((-a).div_euclid(b))
}

/// The square root rounded up.
fn sqrt_ceil(n: u128) -> u128 {
    let root = n.isqrt();
    if root * root < n { root + 1 } else { root }
}

/// The distance light travels in a time, millimetres, rounded down or up.
fn light_mm(ns: i128, up: bool) -> i128 {
    let scaled = ns * LIGHT_M_PER_S as i128;
    if up { div_ceil(scaled, 1_000_000) } else { div_floor(scaled, 1_000_000) }
}

/// How much shorter than light's a path of at most `far_mm` can be, when the signal on it
/// is up to `slower_ppm` slower than light. A path of length d at the speed c (1 − p)
/// takes the time light needs for d / (1 − p), which is d p / (1 − p) more than d.
fn shortfall_mm(far_mm: i128, slower_ppm: u32) -> i128 {
    div_ceil(far_mm * slower_ppm as i128, 1_000_000 - slower_ppm as i128)
}

/// One cell at some depth: which column and which row.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Cell {
    ix: u32,
    iy: u32,
}

/// The sides of a cell, millimetres: `[low, high]` along one axis. The sides of
/// neighbouring cells are rounded outward, so the cells of a depth cover the area.
fn side(min_mm: i64, max_mm: i64, at: u32, depth: u8) -> (i64, i64) {
    let width = max_mm as i128 - min_mm as i128;
    let parts = 1i128 << depth;
    let low = min_mm as i128 + div_floor(at as i128 * width, parts);
    let high = min_mm as i128 + div_ceil((at as i128 + 1) * width, parts);
    (low as i64, high as i64)
}

/// The nearest and the farthest a coordinate inside `[low, high]` can be from `at`.
fn reach(at: i64, low: i64, high: i64) -> (u128, u128) {
    let near = if at < low { low.abs_diff(at) } else if at > high { at.abs_diff(high) } else { 0 };
    let far = at.abs_diff(low).max(at.abs_diff(high));
    (near as u128, far as u128)
}

/// The nearest and the farthest a box can be from a receiver's stated place, millimetres:
/// the first rounded down, the second up. Each side of the box is `(low, high)`.
fn distances(r: &Receiver, x: (i64, i64), y: (i64, i64), z: (i64, i64)) -> (i128, i128) {
    let (nx, fx) = reach(r.x_mm, x.0, x.1);
    let (ny, fy) = reach(r.y_mm, y.0, y.1);
    let (nz, fz) = reach(r.z_mm, z.0, z.1);
    ((nx * nx + ny * ny + nz * nz).isqrt() as i128, sqrt_ceil(fx * fx + fy * fy + fz * fz) as i128)
}

/// The window the distance difference of two receivers lies in, from their times alone:
/// the least rounded down, the most rounded up.
fn window(a: &Receiver, b: &Receiver) -> Window {
    // the earliest a can be after b, and the latest
    let least_ns = a.earliest_ns as i128 - b.latest_ns as i128;
    let most_ns = a.latest_ns as i128 - b.earliest_ns as i128;
    Window { low_mm: light_mm(least_ns, false), high_mm: light_mm(most_ns, true) }
}

struct Search<'a> {
    receivers: &'a [Receiver],
    scene: &'a Scene,
    windows: [[Window; MAX_RECEIVERS]; MAX_RECEIVERS],
}

impl Search<'_> {
    /// Whether some place in the cell may be the emitter's. `false` is certain; `true` is
    /// "it cannot be ruled out".
    fn may_hold(&self, cell: Cell, depth: u8) -> bool {
        let s = self.scene;
        let x = side(s.x_min_mm, s.x_max_mm, cell.ix, depth);
        let y = side(s.y_min_mm, s.y_max_mm, cell.iy, depth);
        // the nearest and the farthest the cell, over the whole height range, is from each receiver
        let mut near = [0i128; MAX_RECEIVERS];
        let mut far = [0i128; MAX_RECEIVERS];
        for (at, r) in self.receivers.iter().enumerate() {
            let (nearest, farthest) = distances(r, x, y, (s.z_min_mm, s.z_max_mm));
            near[at] = (nearest - r.position_bound_mm as i128).max(0);
            far[at] = farthest + r.position_bound_mm as i128;
        }
        for i in 0..self.receivers.len() {
            for j in i + 1..self.receivers.len() {
                let w = self.windows[i][j];
                // a path slower than light is shorter than light's by at most this much
                let short_i = shortfall_mm(far[i], s.slower_ppm);
                let short_j = shortfall_mm(far[j], s.slower_ppm);
                let (low, high) = (w.low_mm - short_i, w.high_mm + short_j);
                // the differences the cell can have, widened: never narrowed
                let (least, most) = (near[i] - far[j], far[i] - near[j]);
                if most < low || high < least {
                    return false;
                }
            }
        }
        true
    }
}

/// The area the emitter of one burst lies in. `CELLS` is how many cells may be kept at
/// one depth, at least four: more room gives a tighter box, never a different promise.
pub fn locate<const CELLS: usize>(receivers: &[Receiver], scene: &Scene, limits: &Limits) -> Result<Outcome, Error> {
    if CELLS < 4 {
        return Err(Error::NoRoom);
    }
    if receivers.len() > MAX_RECEIVERS {
        return Err(Error::TooManyReceivers);
    }
    if limits.max_depth > MAX_DEPTH {
        return Err(Error::DepthOutOfRange);
    }
    if scene.slower_ppm > MAX_SLOWER_PPM {
        return Err(Error::SlowerOutOfRange);
    }
    let in_range = |v: i64| (-MAX_COORD_MM..=MAX_COORD_MM).contains(&v);
    let corners = [scene.x_min_mm, scene.x_max_mm, scene.y_min_mm, scene.y_max_mm, scene.z_min_mm, scene.z_max_mm];
    if !corners.iter().all(|v| in_range(*v)) || !receivers.iter().all(|r| in_range(r.x_mm) && in_range(r.y_mm) && in_range(r.z_mm)) {
        return Err(Error::CoordinateOutOfRange);
    }
    if scene.x_min_mm >= scene.x_max_mm || scene.y_min_mm >= scene.y_max_mm || scene.z_min_mm > scene.z_max_mm {
        return Err(Error::EmptyScene);
    }
    if receivers.iter().any(|r| r.earliest_ns > r.latest_ns) {
        return Err(Error::TimesOutOfOrder);
    }
    if receivers.len() < 3 {
        return Ok(Outcome::NoBound(Why::TooFewReceivers));
    }

    let mut windows = [[Window { low_mm: 0, high_mm: 0 }; MAX_RECEIVERS]; MAX_RECEIVERS];
    for (i, a) in receivers.iter().enumerate() {
        for (j, b) in receivers.iter().enumerate().skip(i + 1) {
            windows[i][j] = window(a, b);
        }
    }
    let search = Search { receivers, scene, windows };

    let whole = Cell { ix: 0, iy: 0 };
    if !search.may_hold(whole, 0) {
        return Ok(Outcome::Inconsistent);
    }
    let mut kept = [whole; CELLS];
    let mut cut = [whole; CELLS];
    let mut count = 1usize;
    let mut depth = 0u8;
    let x_width = scene.x_max_mm.abs_diff(scene.x_min_mm);
    let y_width = scene.y_max_mm.abs_diff(scene.y_min_mm);
    while depth < limits.max_depth {
        // a cell's sides at this depth, rounded up
        let x_cell = x_width.div_ceil(1u64 << depth);
        let y_cell = y_width.div_ceil(1u64 << depth);
        if x_cell <= limits.min_cell_mm.max(1) && y_cell <= limits.min_cell_mm.max(1) {
            break;
        }
        let mut next = 0usize;
        let mut room = true;
        'cells: for cell in &kept[..count] {
            for quarter in 0..4u32 {
                let child = Cell { ix: cell.ix * 2 + (quarter & 1), iy: cell.iy * 2 + (quarter >> 1) };
                if search.may_hold(child, depth + 1) {
                    if next == CELLS {
                        room = false;
                        break 'cells;
                    }
                    cut[next] = child;
                    next += 1;
                }
            }
        }
        if !room {
            // the depth before is the answer: still true, only wider
            break;
        }
        if next == 0 {
            return Ok(Outcome::Inconsistent);
        }
        kept[..next].copy_from_slice(&cut[..next]);
        count = next;
        depth += 1;
    }

    let last = ((1u64 << depth) - 1) as u32;
    let cells = &kept[..count];
    if cells.iter().any(|c| c.ix == 0 || c.iy == 0 || c.ix == last || c.iy == last) {
        return Ok(Outcome::NoBound(Why::ReachesEdge));
    }
    let mut area = Area { x_min_mm: i64::MAX, x_max_mm: i64::MIN, y_min_mm: i64::MAX, y_max_mm: i64::MIN, depth, cells: count as u32 };
    for cell in cells {
        let (x_low, x_high) = side(scene.x_min_mm, scene.x_max_mm, cell.ix, depth);
        let (y_low, y_high) = side(scene.y_min_mm, scene.y_max_mm, cell.iy, depth);
        area.x_min_mm = area.x_min_mm.min(x_low);
        area.x_max_mm = area.x_max_mm.max(x_high);
        area.y_min_mm = area.y_min_mm.min(y_low);
        area.y_max_mm = area.y_max_mm.max(y_high);
    }
    if area.x_extent_mm() > limits.max_extent_mm || area.y_extent_mm() > limits.max_extent_mm {
        return Ok(Outcome::NoBound(Why::TooWide { x_extent_mm: area.x_extent_mm(), y_extent_mm: area.y_extent_mm() }));
    }
    Ok(Outcome::Within(area))
}
