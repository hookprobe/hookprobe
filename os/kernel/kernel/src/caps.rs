// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! P2 — the object-capability system (arch-neutral; needs no HAL).
//!
//! Models seL4's design (see `CAPABILITY_MODEL.md`): memory begins as **Untyped**
//! and is carved into typed objects by **retype**; capabilities live in **CNode**
//! slots (a thread's CSpace) and are named by slot index (CPtr); a **capability
//! derivation tree** (parent links) lets **revoke** delete a whole subtree
//! synchronously — no GC pause — and reclaim the untyped memory.
//!
//! P2 models the derivation + revocation + memory accounting. Untyped is backed
//! by nominal physical ranges here; wiring it to the real frame allocator is a
//! P1b/P2-real follow-up. Type safety is enforced by the `ObjType` tag: a cap of
//! one type can never be used as another.

/// Object kinds an Untyped can be retyped into. Stable codes so a capability's
/// type can be returned to userspace across the syscall boundary.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u64)]
pub enum ObjType {
    Untyped = 0,
    CNode = 1,
    Endpoint = 2,
    Frame = 3,
    Tcb = 4,
    // P12: async signalling objects. A cap of these types names a kernel object by
    // (index, generation) carried in `base`/`watermark`, plus a `badge` stamped at
    // mint time. `Notification` = a badge word + waiter (seL4-exact). `Topic` = a
    // pub-sub channel; `Topic{W}` may publish, `Topic{R}` may subscribe/receive.
    Notification = 5,
    Topic = 6,
}

impl ObjType {
    pub fn code(self) -> u64 {
        self as u64
    }
    pub fn name(self) -> &'static str {
        match self {
            ObjType::Untyped => "Untyped",
            ObjType::CNode => "CNode",
            ObjType::Endpoint => "Endpoint",
            ObjType::Frame => "Frame",
            ObjType::Tcb => "Tcb",
            ObjType::Notification => "Notification",
            ObjType::Topic => "Topic",
        }
    }
}

// Access rights (bitmask). Presence of the cap is authorization; rights refine it.
pub const R: u8 = 1 << 0; // read
pub const W: u8 = 1 << 1; // write
pub const G: u8 = 1 << 2; // grant (may delegate copies)

/// A capability held in a CNode slot: an unforgeable reference to a kernel
/// object + rights + its place in the derivation tree.
#[derive(Clone)]
pub struct Cap {
    pub otype: ObjType,
    pub rights: u8,
    pub base: usize,          // object's physical base (nominal in P2) — P12: object INDEX
    pub size: usize,          // object's size in bytes
    pub watermark: usize,     // Untyped: bytes already retyped — P12: object GENERATION
    // CORE-9: derivation parent as (space, slot, generation-at-mint-time). None = root. The space
    // is the CSpace's own number (never used twice), so a link across CSpaces is one like any
    // other, and one into a CSpace that is gone fits nothing. The generation tag
    // makes a REUSED slot safe: once the parent slot is freed its CSpace generation is
    // bumped, so a stale child recording the OLD generation no longer matches the slot's
    // current occupant and is treated as an ORPHAN — never a descendant, never followed.
    pub parent: Option<Link>,
    // P12: badge stamped at mint time on a Notification/Topic cap. `Signal`/`Publish`
    // use THIS, never a syscall argument — so a badge cannot be forged, only held.
    // Preserved (not amplifiable) across `mint`/`mint_into`. 0 for non-signal caps.
    pub badge: u64,
    // CORE-1: where this Frame cap's memory is mapped for EL0 (`map_frame_cap`): the address space
    // (its table root; 0 = the global one) and the address, or None. `revoke` and `delete` clear
    // exactly this entry. A cap has at most one mapping: a second needs a second cap (`mint`), so
    // none is forgotten. NOT propagated by mint/mint_into: a copy records only what is mapped with it.
    pub mapped: Option<(usize, usize)>,
    // Something of this cap may be in another CSpace (a copy, or what could not be cleared): only a call that is given every
    // CSpace with copies can take it back.
    away: bool,
    // Only during `take_back`.
    doomed: bool,
}

/// A capability's place: (the CSpace's number, slot, the slot's generation).
pub type Link = (u32, usize, u32);

/// What `revoke` or `delete` took back. Not `complete`: something is left, or nothing was done; the memory stays unused.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Taken {
    pub caps: usize,
    pub mappings: usize,
    /// No mapping of what was taken back is left. False: one could not be cleared, and the memory is not used again.
    pub complete: bool,
}

const SLOTS: usize = 64;
/// Number of cap slots per CSpace (public, for callers that iterate a CSpace).
pub const SLOTS_PER_CSPACE: usize = SLOTS;

/// A capability space: one root CNode of `SLOTS` slots (nested CSpaces later).
pub struct CapSpace {
    slots: [Option<Cap>; SLOTS],
    // CORE-9: per-slot GENERATION for the capability derivation tree. Bumped every
    // time a slot is freed (revoke), so a stale child's recorded (slot, gen) parent
    // link stops resolving the instant the slot is reused. Base 1 (0 is reserved to
    // mean "no cap / root"), monotonic per slot; wrap is astronomically distant.
    gen: [u32; SLOTS],
    // This CSpace's number; never used twice in one boot.
    id: u32,
}

static NEXT_SPACE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(1);
fn next_space() -> u32 {
    NEXT_SPACE.fetch_add(1, core::sync::atomic::Ordering::Relaxed)
}

/// Generation a slot starts at. 0 is reserved (no-cap/root sentinel).
const GEN_BASE: u32 = 1;

fn align16(n: usize) -> usize {
    (n + 15) & !15
}

impl CapSpace {
    /// Create a CSpace whose slot 0 holds a root Untyped over [base, base+size).
    /// An EMPTY CSpace (no caps). A child TCB starts here and is handed exactly the
    /// authority its spawner delegates via `mint_into` (CORE-2).
    pub fn empty() -> Self {
        CapSpace {
            slots: [const { None }; SLOTS],
            gen: [GEN_BASE; SLOTS],
            id: next_space(),
        }
    }

    pub fn with_root_untyped(base: usize, size: usize) -> Self {
        let mut s = CapSpace {
            slots: [const { None }; SLOTS],
            gen: [GEN_BASE; SLOTS],
            id: next_space(),
        };
        s.slots[0] = Some(Cap {
            otype: ObjType::Untyped,
            rights: R | W | G,
            base,
            size,
            watermark: 0,
            parent: None,
            badge: 0,
            mapped: None,
            away: false,
            doomed: false,
        });
        s
    }

    fn free_slot(&self) -> Option<usize> {
        (0..SLOTS).find(|&i| self.slots[i].is_none())
    }

    /// Number of live capabilities.
    pub fn count(&self) -> usize {
        self.slots.iter().filter(|c| c.is_some()).count()
    }

    pub fn get(&self, slot: usize) -> Option<&Cap> {
        self.slots.get(slot).and_then(|c| c.as_ref())
    }

    /// CORE-9: current generation of a slot (the tag a child records at mint time).
    /// Out-of-range slots report 0 (the reserved sentinel — never a valid live tag).
    pub fn gen_of(&self, slot: usize) -> u32 {
        self.gen.get(slot).copied().unwrap_or(0)
    }

    /// The link a child of `slot` records.
    fn link(&self, slot: usize) -> Link {
        (self.id, slot, self.gen_of(slot))
    }

    /// CORE-9: is slot `i` a LIVE (non-stale) derivation child of slot `parent`?
    /// True iff `i`'s recorded parent link is `(parent, gen[parent])` — i.e. it was
    /// minted from the CURRENT occupant of `parent`, not a since-freed predecessor.
    fn is_live_child_of(&self, i: usize, parent: usize) -> bool {
        match self.slots.get(i).and_then(|c| c.as_ref()).and_then(|c| c.parent) {
            Some(l) => l == self.link(parent),
            None => false,
        }
    }

    /// Retype: carve one object of `otype`/`size` out of the Untyped at `ut_slot`.
    /// Returns the new slot, or an error string (kept as the sole allocation path
    /// — the kernel never mallocs; policy is here, in the caller's CSpace).
    pub fn retype(&mut self, ut_slot: usize, otype: ObjType, size: usize) -> Result<usize, &'static str> {
        let (base, need) = {
            let ut = self.slots.get(ut_slot).and_then(|c| c.as_ref()).ok_or("empty slot")?;
            if ut.otype != ObjType::Untyped {
                return Err("not an Untyped cap"); // type safety: can't retype a non-untyped
            }
            if ut.rights & W == 0 {
                return Err("retype requires the Write right");
            }
            // Reject an out-of-range size BEFORE rounding, so align16() can't
            // overflow (wrap to a tiny `need` that passes the watermark check).
            if size > ut.size {
                return Err("request exceeds untyped");
            }
            let need = align16(size.max(16));
            if ut.watermark + need > ut.size {
                return Err("out of untyped memory");
            }
            (ut.base + ut.watermark, need)
        };
        let dst = self.free_slot().ok_or("no free slot")?;
        // CORE-9: tag the parent link with the Untyped's CURRENT generation.
        let parent = Some(self.link(ut_slot));
        // Bump the untyped watermark (this memory is now spoken for). Graceful,
        // not `unwrap` — `ut_slot` was validated above, but never panic in a
        // runtime cap operation (fail-closed by returning an error instead).
        match self.slots.get_mut(ut_slot).and_then(|c| c.as_mut()) {
            Some(ut) => ut.watermark += need,
            None => return Err("untyped vanished mid-retype"),
        }
        // CORE-3/XC-7: ZERO the reclaimed Untyped memory before it backs the new
        // object. After a `revoke` resets the watermark, this same range may have
        // previously backed another tenant's object (e.g. a Frame holding secrets);
        // without scrubbing, retype would leak those stale bytes into the new cap.
        // seL4's reset-on-reuse. `base` is a kernel-accessible identity-mapped address
        // (Untyped is backed by real reserved physical memory).
        unsafe { core::ptr::write_bytes(base as *mut u8, 0, need) };
        self.slots[dst] = Some(Cap {
            otype,
            rights: R | W | G,
            base,
            size: need,
            watermark: 0,
            parent,
            badge: 0,
            mapped: None,
            away: false,
            doomed: false,
        });
        Ok(dst)
    }

    /// Depth in the derivation tree (root = 0), for pretty-printing.
    pub fn depth(&self, mut slot: usize) -> usize {
        let mut d = 0;
        while let Some(Some(c)) = self.slots.get(slot) {
            match c.parent {
                // CORE-9: follow the link ONLY if its generation still matches the
                // parent slot's current occupant. A stale link (recorded gen != current
                // gen) is an ORPHAN: stop — do not follow it into an unrelated subtree.
                Some((sp, p, g)) if sp == self.id && g == self.gen_of(p) => {
                    d += 1;
                    slot = p;
                }
                _ => break,
            }
        }
        d
    }

    /// Delete every capability derived from `slot` in THIS CSpace, keep `slot` itself, and reclaim its Untyped memory.
    /// With a copy in another CSpace this changes nothing and is not `complete`: that needs [`revoke_in`].
    pub fn revoke(&mut self, slot: usize) -> Taken {
        let id = self.id;
        take_back(&mut [self], id, slot, false)
    }

    /// Take away the capability at `slot` itself, with everything derived from it in this CSpace.
    pub fn delete(&mut self, slot: usize) -> Taken {
        let id = self.id;
        take_back(&mut [self], id, slot, true)
    }

    /// Remove the capability at `i`: its mapping, its endpoint, then the slot. (mappings cleared, all of them gone) While its
    /// mapping cannot be cleared it keeps its slot, without rights and as a child of `top`, so that the next try finds it.
    fn drop_slot(&mut self, i: usize, top: Link) -> (usize, bool) {
        let me = self.link(i);
        let Some(c) = self.slots[i].as_mut() else { return (0, true) };
        let mut maps = 0;
        if let (ObjType::Frame, Some((root, va))) = (c.otype, c.mapped) {
            // CORE-1: severing authority, not just the slot: the entry this cap was mapped with, in the
            // address space it was mapped in, and only while it still names this memory.
            if !clear(root, va, c.base) {
                (c.rights, c.doomed) = (0, false);
                if me != top {
                    c.parent = Some(top);
                }
                return (0, false);
            }
            maps = 1;
        }
        if c.otype == ObjType::Endpoint {
            // R1 IPC-sever (the Endpoint analogue of the Frame-unmap above):
            // deleting an Endpoint cap tears down its synchronous-IPC rendezvous
            // FAIL-CLOSED — a TCB parked on the object is woken RC_DENIED (never
            // hung) and the object generation is bumped so ALL caps to it fail
            // closed. `base` = object index, `watermark` = object generation. A
            // retyped-Endpoint cap (base = nominal phys addr, index >= table size)
            // names no live object, so this is a safe no-op for the P2 self-tests.
            crate::ipc::on_endpoint_cap_deleted(c.base, c.watermark as u32);
        }
        self.slots[i] = None;
        // CORE-9: bump the freed slot's generation so any lingering stale
        // child pointing here (old gen) can never re-attach to a future reuse.
        self.gen[i] = self.gen[i].wrapping_add(1).max(GEN_BASE);
        (maps, true)
    }

    /// Rights enforcement (B-9). Delegate a rights-DIMINISHED copy of the cap at
    /// `slot` into a fresh slot: the new cap references the SAME object but with
    /// rights `requested & source.rights` — rights can only be NARROWED, never
    /// amplified (the core capability property) — and only if the source holds the
    /// **Grant** right. Returns the new slot.
    pub fn mint(&mut self, slot: usize, requested: u8) -> Result<usize, &'static str> {
        let (otype, rights, base, size, watermark, badge) = {
            let src = self.get(slot).ok_or("empty slot")?;
            if src.rights & G == 0 {
                return Err("mint requires the Grant right");
            }
            if src.otype == ObjType::Untyped {
                return Err("an Untyped is not copied"); // two caps would each count what of the memory is used
            }
            // P12: carry the object identity (index=base, generation=watermark) and the
            // badge UNCHANGED — mint may only NARROW rights, never re-stamp a badge.
            (src.otype, requested & src.rights, src.base, src.size, src.watermark, src.badge)
        };
        let dst = self.free_slot().ok_or("no free slot")?;
        // CORE-9: tag the derivation link with the source slot's current generation.
        let parent = Some(self.link(slot));
        self.slots[dst] = Some(Cap { otype, rights, base, size, watermark, parent, badge, mapped: None, away: false, doomed: false });
        Ok(dst)
    }

    /// CORE-2 — cross-CSpace DELEGATION: grant a rights-narrowed copy of `src_slot`
    /// FROM this CSpace INTO another TCB's CSpace `dst`. This is how an EL0 driver /
    /// P12 subscriber is handed EXACTLY the authority it should hold, and no more —
    /// requires the Grant right, and rights can only NARROW (`requested & src.rights`),
    /// never amplify. Returns the slot assigned in `dst`. The copy is a child of `src_slot`
    /// like one made by `mint`: [`revoke_in`] and [`delete_in`] reach it.
    #[optimize(size)]
    pub fn mint_into(
        &mut self,
        src_slot: usize,
        requested: u8,
        dst: &mut CapSpace,
    ) -> Result<usize, &'static str> {
        let src = self.get(src_slot).ok_or("empty slot")?;
        if src.rights & G == 0 {
            return Err("mint requires the Grant right");
        }
        if src.otype == ObjType::Untyped {
            return Err("an Untyped is not copied");
        }
        let cap = Cap {
            otype: src.otype,
            rights: requested & src.rights,
            base: src.base,
            size: src.size,
            // P12: preserve object identity (generation) + the badge across the CSpace
            // boundary; the delegated cap names the SAME object with (only) NARROWED rights.
            watermark: src.watermark,
            parent: Some(self.link(src_slot)),
            badge: src.badge,
            // CORE-1: a delegated copy records no mapping of its own (only the cap that
            // was actually `map_frame_cap`'d records it), so revoke unmaps each entry once.
            mapped: None,
            away: false,
            doomed: false,
        };
        let d = dst.free_slot().ok_or("no free slot in dst")?;
        if !hold(dst.id) {
            return Err("too many programs hold copies"); // one that is not known could not be asked for
        }
        dst.slots[d] = Some(cap);
        if let Some(c) = self.slots[src_slot].as_mut() {
            c.away = true;
        }
        Ok(d)
    }

    /// P12 — install a Notification/Topic object cap into a free slot: names the
    /// kernel object `(index, generation)` with `rights` and a `badge` stamped now.
    /// This is the STATIC, kernel-side object-cap creation (Microkit-style) — an EL0
    /// task can NEVER mint an object cap or a badge for itself; the kernel hands it
    /// exactly the authority it should hold (e.g. `Topic{W}` to a sensor driver, or
    /// `Topic{R}` to the rule engine). Returns the assigned slot.
    pub fn install_object(
        &mut self,
        otype: ObjType,
        rights: u8,
        index: usize,
        generation: u32,
        badge: u64,
    ) -> Result<usize, &'static str> {
        let dst = self.free_slot().ok_or("no free slot")?;
        self.slots[dst] = Some(Cap {
            otype,
            rights,
            base: index,
            size: if otype == ObjType::Frame { 4096 } else { 0 },
            watermark: generation as usize,
            parent: None,
            badge,
            mapped: None,
            away: false,
            doomed: false,
        });
        Ok(dst)
    }

    /// The enforcement point on capability invocation: true only if the cap at
    /// `slot` holds ALL of the `need` rights.
    pub fn has_rights(&self, slot: usize, need: u8) -> bool {
        self.get(slot).is_some_and(|c| c.rights & need == need)
    }

    /// Type-safe **and** rights-checked Frame view: the cap must be a Frame AND
    /// hold every right in `need` (e.g. `W` before a write is granted).
    pub fn as_frame_rights(&self, slot: usize, need: u8) -> Result<&Cap, &'static str> {
        let c = self.as_frame(slot)?;
        if c.rights & need != need {
            return Err("insufficient rights");
        }
        Ok(c)
    }

    /// CORE-1 — the cap-gated EL0 mapping path: map the Frame cap at `slot` into the
    /// owner's VSpace at `va`, with the memory attributes DERIVED from the cap's rights,
    /// and RECORD the mapping on the cap so `revoke` can later sever it. This is the
    /// confused-deputy fix for grants: authority to touch a frame's memory now flows
    /// through a *capability invocation* that is rights-checked and revocation-tracked,
    /// not an ad-hoc `map_user_*` call the kernel keeps no account of.
    ///
    /// * `has_rights` gate FIRST (`as_frame_rights`): the cap must be a Frame AND hold
    ///   every right in `need` — a driver with no cap, the wrong type, or too-few rights
    ///   is refused before a single PTE is written.
    /// * RIGHTS → ATTRIBUTES: the mapping is writable **only** if the caller both holds
    ///   and requests the `W` right (`need & W`). A cap lacking `W` can never request it
    ///   (the `has_rights` gate fails), so an RO cap is structurally forced to an AP
    ///   read-only mapping — EL0 can read but not write the frame.
    /// * RECORD: the address space and `va` on the cap, so revoke knows exactly which L3
    ///   entry to invalidate. A cap that is mapped is refused a second mapping: its record
    ///   of the first would be lost, and with it the way to take that mapping back.
    pub fn map_frame_cap(&mut self, slot: usize, va: usize, need: u8) -> Result<(), &'static str> {
        // Enforcement point: Frame type + ALL requested rights, BEFORE any mapping.
        let (pa, writable) = {
            let c = self.as_frame_rights(slot, need)?;
            Self::whole_page(c)?;
            if need & (R | W) == 0 {
                return Err("a mapping needs a right");
            }
            if c.mapped.is_some() {
                return Err("map_frame_cap: the cap is mapped already");
            }
            // Writable iff W is both held (checked above) and requested. RO otherwise.
            (c.base, need & W != 0)
        };
        // Route the grant through the backend-neutral mapper (RO if no W right).
        if !arch_aarch64::map_user_frame(va, pa, writable) {
            return Err("map_frame_cap: backend refused the mapping");
        }
        // Record the live mapping against the cap so revoke severs exactly this VA.
        match self.slots.get_mut(slot).and_then(|c| c.as_mut()) {
            Some(c) => c.mapped = Some((0, va)),
            None => return Err("cap vanished mid-map"),
        }
        Ok(())
    }

    /// M5.1 — the CORE-1 enforced-cap mapping into a SPECIFIC (per-TCB) address space,
    /// with an explicit `executable` bit for the ELF loader. Same enforcement discipline
    /// as `map_frame_cap` (Frame type + ALL requested rights checked FIRST, RO cap forced
    /// to an AP-RO mapping, address space and VA recorded for revoke), extended two ways the loader needs:
    ///   * it maps into `l1_root` (the loaded task's OWN VSpace), not the global root; and
    ///   * it carries a W^X-checked `executable` attribute — a segment may be writable
    ///     (RW+NX) OR executable (RO+X), NEVER both. A `writable && executable` request is
    ///     REFUSED here (defense in depth on top of the ELF parser's W^X check), so no PTE
    ///     can ever be both W and X regardless of how the caller derived its flags.
    ///     The rights model still gates writability: an EL0 code page is mapped from an R-only
    ///     cap (executable=true), a data page from a W cap (executable=false).
    #[cfg(not(feature = "cm5"))]
    pub fn map_frame_cap_in(
        &mut self,
        l1_root: usize,
        slot: usize,
        va: usize,
        need: u8,
        executable: bool,
    ) -> Result<(), &'static str> {
        // Enforcement point: Frame type + ALL requested rights, BEFORE any mapping.
        let (pa, writable) = {
            let c = self.as_frame_rights(slot, need)?;
            Self::whole_page(c)?;
            if need & (R | W) == 0 {
                return Err("a mapping needs a right");
            }
            if c.mapped.is_some() {
                return Err("map_frame_cap_in: the cap is mapped already");
            }
            (c.base, need & W != 0)
        };
        // W^X at the mapping boundary — never both writable and executable.
        if writable && executable {
            return Err("map_frame_cap_in: W^X violation (writable+executable)");
        }
        if !arch_aarch64::map_user_frame_in(l1_root, va, pa, writable, executable) {
            return Err("map_frame_cap_in: backend refused the mapping");
        }
        match self.slots.get_mut(slot).and_then(|c| c.as_mut()) {
            Some(c) => c.mapped = Some((l1_root, va)),
            None => return Err("cap vanished mid-map"),
        }
        Ok(())
    }

    /// A mapping covers a whole page, so the Frame must own one: a smaller one would show its neighbour's memory.
    fn whole_page(c: &Cap) -> Result<(), &'static str> {
        if c.size < 4096 || !c.base.is_multiple_of(4096) { Err("the Frame is not a whole page") } else { Ok(()) }
    }

    /// Type-safe view: succeeds only if the cap really is a Frame.
    pub fn as_frame(&self, slot: usize) -> Result<&Cap, &'static str> {
        match self.get(slot) {
            Some(c) if c.otype == ObjType::Frame => Ok(c),
            Some(_) => Err("type mismatch: not a Frame"),
            None => Err("empty slot"),
        }
    }

    /// Print the derivation tree (creation order == ascending slot == parents first).
    pub fn print_tree(&self) {
        for i in 0..SLOTS {
            if let Some(c) = &self.slots[i] {
                for _ in 0..self.depth(i) {
                    arch_aarch64::_print(format_args!("    "));
                }
                arch_aarch64::_print(format_args!(
                    "[{}] {:?}  {} B\n",
                    i, c.otype, c.size
                ));
            }
        }
    }
}

/// Clear one mapping; true = the entry does not name this memory (any more).
fn clear(root: usize, va: usize, pa: usize) -> bool {
    #[cfg(not(feature = "cm5"))]
    if CLEAR_FAILS.load(core::sync::atomic::Ordering::Relaxed) {
        return false;
    }
    arch_aarch64::unmap_user_frame_in(root, va, pa)
}
/// Only for the self-test: no mapping can be cleared.
#[cfg(not(feature = "cm5"))]
static CLEAR_FAILS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The CSpaces that were given a copy and still exist, by number (0 = free). A call that leaves one of them out is refused.
static HOLDERS: [core::sync::atomic::AtomicU32; 64] = [const { core::sync::atomic::AtomicU32::new(0) }; 64];
fn hold(id: u32) -> bool {
    use core::sync::atomic::Ordering::Relaxed;
    HOLDERS.iter().any(|h| h.load(Relaxed) == id) || HOLDERS.iter().any(|h| h.compare_exchange(0, id, Relaxed, Relaxed).is_ok())
}
fn let_go(id: u32) {
    use core::sync::atomic::Ordering::Relaxed;
    for h in &HOLDERS {
        let _ = h.compare_exchange(id, 0, Relaxed, Relaxed);
    }
}

/// A mapping was lost: its CSpace ended before it was cleared. Which memory it shows is not known any more, so from then
/// on nothing that is taken back is given out again until the next start.
static LOST: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
fn lost() {
    let before = LOST.swap(true, core::sync::atomic::Ordering::Relaxed);
    #[cfg(not(feature = "cm5"))]
    if CLEAR_FAILS.load(core::sync::atomic::Ordering::Relaxed) {
        return; // the self-test makes this on purpose, and takes it back
    }
    if !before {
        arch_aarch64::_print(format_args!(" [CAPS] a page could not be taken from a program that ended: memory is not reused from now on\n"));
    }
}

impl Drop for CapSpace {
    #[optimize(size)]
    fn drop(&mut self) {
        let from_others = |c: &Cap| c.mapped.is_some() && c.parent.is_some_and(|p| p.0 != self.id);
        if self.slots.iter().flatten().any(from_others) {
            lost(); // it did not go through `hand_up`
        }
        let_go(self.id);
    }
}

/// `revoke` across CSpaces: everything derived from (`id`, `slot`). `spaces` = every CSpace that may hold something of it;
/// with one missing nothing is changed.
#[allow(dead_code)]
pub fn revoke_in(spaces: &mut [&mut CapSpace], id: u32, slot: usize) -> Taken {
    take_back(spaces, id, slot, false)
}

/// `delete` across CSpaces: the capability itself too.
#[allow(dead_code)]
pub fn delete_in(spaces: &mut [&mut CapSpace], id: u32, slot: usize) -> Taken {
    take_back(spaces, id, slot, true)
}

/// Remove the subtree of (`id`, `slot`), with the capability itself when `itself`. No recursion and no list that can be too
/// short: first everything that hangs on it is marked, pass after pass until nothing is added, then what is marked goes.
/// Synchronous: when it returns `complete`, the hardware has finished with every translation (each clear ends in `dsb ish`).
/// A CSpace that may hold a copy and is not in `spaces` stops it before anything is changed.
#[optimize(size)]
fn take_back(spaces: &mut [&mut CapSpace], id: u32, slot: usize, itself: bool) -> Taken {
    use core::sync::atomic::Ordering::Relaxed;
    let mut t = Taken { caps: 0, mappings: 0, complete: false };
    let Some(top) = spaces.iter().position(|s| s.id == id && s.get(slot).is_some()) else { return t };
    let me = spaces[top].link(slot);
    let doom = |s: &mut CapSpace, i: usize, d: bool| s.slots[i].as_mut().map(|c| c.doomed = d);
    doom(spaces[top], slot, true);
    loop {
        let mut more = false;
        for k in 0..spaces.len() {
            for i in 0..SLOTS {
                let Some(Some((sp, p, g))) = spaces[k].slots[i].as_ref().filter(|c| !c.doomed).map(|c| c.parent) else { continue };
                let hangs = spaces.iter().find(|s| s.id == sp).is_some_and(|s| s.gen_of(p) == g && s.get(p).is_some_and(|c| c.doomed));
                if hangs {
                    doom(spaces[k], i, true);
                    more = true;
                }
            }
        }
        if !more {
            break;
        }
    }
    let marked = |s: &CapSpace, i: usize| s.slots[i].as_ref().is_some_and(|c| c.doomed);
    let missing = HOLDERS.iter().map(|h| h.load(Relaxed)).any(|h| h != 0 && !spaces.iter().any(|s| s.id == h));
    if missing && spaces.iter().any(|s| s.slots.iter().flatten().any(|c| c.doomed && c.away)) {
        spaces.iter_mut().flat_map(|s| s.slots.iter_mut().flatten()).for_each(|c| c.doomed = false);
        return t;
    }
    t.complete = !LOST.load(Relaxed);
    for (k, s) in spaces.iter_mut().enumerate() {
        for i in 0..SLOTS {
            if marked(s, i) && !(k == top && i == slot) {
                let (maps, gone) = s.drop_slot(i, me);
                t.mappings += maps;
                t.caps += gone as usize;
                t.complete &= gone;
            }
        }
    }
    doom(spaces[top], slot, false);
    if itself && t.complete {
        let (maps, gone) = spaces[top].drop_slot(slot, me);
        return Taken { caps: t.caps + gone as usize, mappings: t.mappings + maps, complete: gone };
    }
    if let Some(c) = spaces[top].slots[slot].as_mut() {
        if itself {
            c.rights = 0; // what is left hangs on it, so it stays until that is gone; nothing can be done with it
            if let (ObjType::Frame, Some((root, va))) = (c.otype, c.mapped) {
                if clear(root, va, c.base) {
                    c.mapped = None;
                    t.mappings += 1;
                }
            }
        }
        c.away = !t.complete; // what is left may be in another CSpace
        // Reclaim untyped memory now that nothing is derived from it; memory EL0 may still reach is never given out again.
        if c.otype == ObjType::Untyped {
            c.watermark = if t.complete { 0 } else { c.size };
        }
    }
    t
}

/// A CSpace is going away with its task: what it passed on now counts as passed on by whoever gave it that right, so a
/// `revoke` further up still finds it. What it had mapped is cleared here, in whatever address space it is.
#[optimize(size)]
pub fn hand_up(gone: &mut CapSpace, others: &mut dyn Iterator<Item = &mut CapSpace>) {
    for c in gone.slots.iter_mut().flatten() {
        if let (ObjType::Frame, Some((root, va))) = (c.otype, c.mapped) {
            if !clear(root, va, c.base) {
                lost();
            }
            c.mapped = None;
        }
    }
    let_go(gone.id);
    for o in others {
        for c in o.slots.iter_mut().flatten() {
            // at most one step per slot of the CSpace: links inside it lead towards its root
            for _ in 0..SLOTS {
                match c.parent {
                    Some((sp, p, g)) if sp == gone.id => {
                        c.parent = gone.get(p).filter(|_| gone.gen_of(p) == g).and_then(|x| x.parent);
                    }
                    _ => break,
                }
            }
        }
    }
}

/// `[P2-takeback]`: a right given to another program, mapped there, and taken back. `other` = a second address space's
/// table root (0: this backend has none to give; both mappings then use the global one). `va`: two free pages.
pub fn takeback_selftest(base: usize, other: usize, va: [usize; 2]) -> bool {
    let present = |root: usize, va: usize| arch_aarch64::user_frame_desc_in(root, va) & 1 != 0;
    let map = |cs: &mut CapSpace, root: usize, slot: usize, va: usize| {
        #[cfg(not(feature = "cm5"))]
        if root != 0 {
            return cs.map_frame_cap_in(root, slot, va, R, false).is_ok();
        }
        let _ = root;
        cs.map_frame_cap(slot, va, R).is_ok()
    };
    let mut owner = CapSpace::with_root_untyped(base, 4096 * 2);
    let (mut a, mut b) = (CapSpace::empty(), CapSpace::empty());
    let Ok(f) = owner.retype(0, ObjType::Frame, 4096) else { return false };
    let Ok(g) = owner.retype(0, ObjType::Frame, 4096) else { return false };
    // owner -> a -> b, and b maps it in its own address space; the owner maps another frame at the same address
    let Ok(fa) = owner.mint_into(f, R | G, &mut a) else { return false };
    let Ok(fb) = a.mint_into(fa, R, &mut b) else { return false };
    let mapped = map(&mut b, other, fb, va[0]) && present(other, va[0]);
    let twice = !map(&mut b, other, fb, va[1]) && !present(other, va[1]);
    let same_va = other != 0 && map(&mut owner, 0, g, va[0]);
    // the middle program ends: its copy goes, the chain does not
    hand_up(&mut a, &mut [&mut owner, &mut b].into_iter());
    drop(a);
    let id = owner.id;
    // the owner alone cannot take it back, and does not act as if it had
    let part = owner.revoke(0);
    let alone = !part.complete && part.caps == 0 && b.count() == 1 && owner.retype(0, ObjType::Frame, 16).is_err();
    let t = revoke_in(&mut [&mut owner, &mut b], id, f);
    let taken = t == Taken { caps: 1, mappings: 1, complete: true } && b.count() == 0 && !present(other, va[0]) && owner.get(f).is_some();
    let precise = other == 0 || (same_va && present(0, va[0]));
    // `delete` takes the capability itself, and its slot fits no old link
    let d = delete_in(&mut [&mut owner, &mut b], id, g);
    let deleted = d == Taken { caps: 1, mappings: usize::from(same_va), complete: true } && owner.get(g).is_none() && !present(0, va[0]);
    // an entry that names other memory by now is not touched
    let Ok(h) = owner.mint(f, R) else { return false };
    let moved = map(&mut owner, 0, h, va[1]) && arch_aarch64::map_user_frame(va[1], base + 4096, false);
    let left = owner.delete(h).complete && present(0, va[1]);
    let cleared = arch_aarch64::unmap_user_frame_in(0, va[1], base + 4096) && !present(0, va[1]);
    drop(b);
    let many = many_selftest(&mut owner, va[1]);
    let ok = mapped && twice && alone && taken && precise && deleted && moved && left && cleared && many;
    arch_aarch64::_print(format_args!(
        " [P2-takeback] {} — mapped by the program it was passed on to={} no second mapping with one right={} taken back through a program that is gone, in its own address space={} the owner's page at the same address stays={}{} deleted with its mapping={} an entry for other memory is left alone={} not without the other program's CSpace={} 300 copies in five programs, and a page that cannot be taken back at once={}\n",
        if ok { "PASS" } else { "FAIL" }, mapped, twice, taken, precise, if other == 0 { " (not asked: one address space here)" } else { "" }, deleted, moved && left && cleared, alone, many));
    ok
}

/// 300 copies over five CSpaces, most in one chain, the last one mapped: all go in one call. And while a mapping cannot be
/// cleared, the memory is not given out again, however often the owner asks.
#[optimize(size)]
fn many_selftest(owner: &mut CapSpace, va: usize) -> bool {
    // (a plain `[None; 5]` is not all zero bytes, and would take 32 KB of the image)
    static mut SPARE: core::mem::MaybeUninit<[Option<CapSpace>; 5]> = core::mem::MaybeUninit::uninit();
    // SAFETY: the self-tests run once, on core 0, before any other thread; each entry is written before the first use.
    let spare = unsafe {
        let p = core::ptr::addr_of_mut!(SPARE).cast::<Option<CapSpace>>();
        for i in 0..5 {
            p.add(i).write(None);
        }
        &mut *p.cast::<[Option<CapSpace>; 5]>()
    };
    let id = owner.id;
    let everything = |owner: &mut CapSpace, spare: &mut [Option<CapSpace>; 5]| {
        let [Some(a), Some(b), Some(c), Some(d), Some(e)] = spare else { return Taken { caps: 0, mappings: 0, complete: false } };
        revoke_in(&mut [owner, a, b, c, d, e], id, 0)
    };
    spare.iter_mut().for_each(|s| *s = Some(CapSpace::empty()));
    if !everything(owner, spare).complete {
        return false;
    }
    let Ok(f) = owner.retype(0, ObjType::Frame, 4096) else { return false };
    for s in spare.iter_mut().flatten() {
        let mut last = owner.mint_into(f, R | G, s);
        for _ in 1..60 {
            last = last.and_then(|l| s.mint(l, R | G));
        }
        if last.and_then(|l| s.map_frame_cap(l, va, R)).is_err() {
            return false;
        }
    }
    let gone = |spare: &[Option<CapSpace>; 5]| spare.iter().flatten().all(|s| s.count() == 0) && arch_aarch64::user_frame_desc_in(0, va) & 1 == 0;
    #[cfg(not(feature = "cm5"))]
    {
        use core::sync::atomic::Ordering::Relaxed;
        CLEAR_FAILS.store(true, Relaxed);
        let (one, two) = (everything(owner, spare), everything(owner, spare));
        // (the owner alone is refused as well: what is left is with the others)
        let kept = !owner.revoke(0).complete && owner.retype(0, ObjType::Frame, 16).is_err() && !gone(spare);
        CLEAR_FAILS.store(false, Relaxed);
        let three = everything(owner, spare);
        let kept = kept && gone(spare);
        // a program ends and its page cannot be cleared: nothing is given out again
        let Ok(f) = owner.retype(0, ObjType::Frame, 4096) else { return false };
        let Some(s) = spare[0].as_mut() else { return false };
        if owner.mint_into(f, R, s).and_then(|l| s.map_frame_cap(l, va, R)).is_err() {
            return false;
        }
        CLEAR_FAILS.store(true, Relaxed);
        hand_up(s, &mut core::iter::once(&mut *owner));
        CLEAR_FAILS.store(false, Relaxed);
        let kept = kept && !everything(owner, spare).complete && owner.retype(0, ObjType::Frame, 16).is_err();
        LOST.store(false, Relaxed); // the test's own
        let kept = kept && clear(0, va, owner.get(0).map_or(0, |c| c.base)) && everything(owner, spare).complete;
        spare.iter_mut().for_each(|s| *s = None);
        kept && one == Taken { caps: 296, mappings: 0, complete: false } && two == Taken { caps: 0, mappings: 0, complete: false }
            && three == Taken { caps: 5, mappings: 5, complete: true } && owner.retype(0, ObjType::Frame, 16).is_ok()
    }
    #[cfg(feature = "cm5")]
    {
        let ok = everything(owner, spare) == Taken { caps: 301, mappings: 5, complete: true } && gone(spare);
        spare.iter_mut().for_each(|s| *s = None);
        ok && owner.retype(0, ObjType::Frame, 16).is_ok()
    }
}


/// CORE-9 `[P2-gen]` self-proof: a slot that is freed and then REUSED must not let a
/// stale child (one whose parent link records the slot's OLD generation) re-attach to
/// the new occupant. Runs kernel-side (needs private `slots`/`gen` access to implant a
/// stale child that OUTLIVED its parent — precisely the situation per-TCB CSpace churn
/// / cross-CSpace reuse creates, but which the public API alone cannot construct today).
/// `base` must be a real reserved region (retype zero-scrubs the backing memory).
pub fn core9_gen_selftest(base: usize) -> bool {
    let mut cs = CapSpace::with_root_untyped(base, 64 * 1024);

    // Normal derivation: root(0) -> parent P (a sub-Untyped) -> a real child of P.
    let p = match cs.retype(0, ObjType::Untyped, 8 * 1024) { Ok(s) => s, Err(_) => return false };
    let old_gen = cs.gen_of(p);
    let c = match cs.retype(p, ObjType::Frame, 1024) { Ok(s) => s, Err(_) => return false };
    // Capture the child's parent link = (P, old_gen). This is the value a *stale* child
    // keeps clutching after P is freed underneath it.
    let stale_link = match cs.slots.get(c).and_then(|x| x.as_ref()).and_then(|x| x.parent) {
        Some(l) => l, None => return false,
    };

    // Free slot P (reclaim the whole subtree, as a real teardown would): bumps gen[P].
    let _ = cs.revoke(0);
    let freed_and_bumped = stale_link == (cs.id, p, old_gen) && cs.gen_of(p) != old_gen;

    // REUSE slot P with a brand-new object — retype lands in the lowest free slot (= P).
    let newcap = match cs.retype(0, ObjType::Frame, 1024) { Ok(s) => s, Err(_) => return false };
    let slot_reused = newcap == p && cs.gen_of(newcap) != old_gen;

    // Implant a cap that STILL records the old link (P, old_gen) in a fresh slot — a
    // stale child that survived its parent's death and now dangles at the reused slot.
    let stale_slot = match cs.free_slot() { Some(s) => s, None => return false };
    let mut stale = match cs.slots.get(newcap).and_then(|x| x.clone()) { Some(x) => x, None => return false };
    stale.parent = Some(stale_link); // (P, old_gen), pointing at the REUSED slot
    cs.slots[stale_slot] = Some(stale);

    // A genuine child of the NEW occupant (current generation) — the control. `mint`
    // derives a CDT child (parent = (newcap, current gen)) from the Frame's Grant right.
    let realchild = match cs.mint(newcap, R | W | G) { Ok(s) => s, Err(_) => return false };

    // PROOF: revoking the new cap deletes its real child but MUST spare the stale one,
    // and the stale link must not resolve as a live child of the reused slot.
    let not_descendant = !cs.is_live_child_of(stale_slot, newcap);
    let _ = cs.revoke(newcap);
    let stale_survived = cs.get(stale_slot).is_some();
    let real_deleted = cs.get(realchild).is_none();

    freed_and_bumped && slot_reused && not_descendant && stale_survived && real_deleted
}

/// PH7 (XC-15) — arch-agnostic capability-invariant property checks, run on BOTH MMU
/// backends (QEMU `mmu.rs` + CM5 `mmu_cm5.rs`) so a single-backend blind spot (the class
/// of bug the metal-only HMAC break exposed) can't hide. Deterministic, no_std "property"
/// sweep. Checks:
///   (1) `mint` NARROWS rights to exactly `requested & source.rights` and never amplifies,
///       across ALL 8 rights combinations;
///   (2) type-tag safety — a Frame is usable as a Frame, an Endpoint is NOT;
///   (3) `revoke` severs a child subtree AND bumps its generation (CORE-9);
///   (4) `mint` WITHOUT the Grant right is refused (no unauthorized delegation).
/// `base` must point at scratch RAM the retype scrub may write. Returns true iff all hold.
pub fn cap_invariants_selftest(base: usize) -> bool {
    let mut ok = true;
    let mut cs = CapSpace::with_root_untyped(base, 256 * 1024);
    let Ok(whole) = cs.retype(0, ObjType::Frame, 1024) else { return false };
    let root_rights = cs.get(whole).map(|c| c.rights).unwrap_or(0);
    ok &= cs.mint(0, R | W | G).is_err(); // an Untyped is not copied

    // (1) mint narrows to exactly `requested & source.rights`, never amplifies.
    for r in 0u8..8 {
        match cs.mint(whole, r) {
            Ok(d) => {
                let cr = cs.get(d).map(|c| c.rights).unwrap_or(0xff);
                if cr != (r & root_rights) || (cr & !root_rights) != 0 {
                    ok = false;
                }
            }
            Err(_) => ok = false, // it holds Grant, so mint MUST succeed
        }
    }

    // (4) a cap WITHOUT the Grant right cannot delegate (closes any amplification path).
    match cs.mint(whole, R) {
        Ok(nog) => {
            if cs.mint(nog, R | W | G).is_ok() {
                ok = false;
            }
        }
        Err(_) => ok = false,
    }

    // (2) type-tag safety: a Frame is usable as a Frame; an Endpoint is NOT.
    match (cs.retype(0, ObjType::Frame, 1024), cs.retype(0, ObjType::Endpoint, 0)) {
        (Ok(f), Ok(e)) => {
            if cs.as_frame(f).is_err() || cs.as_frame(e).is_ok() {
                ok = false;
            }
        }
        _ => ok = false,
    }

    // (3) revoke severs a child subtree + bumps its generation.
    if let Ok(a) = cs.retype(0, ObjType::Untyped, 16 * 1024) {
        if let Ok(b) = cs.retype(a, ObjType::Frame, 1024) {
            let gen_b = cs.gen_of(b);
            let _ = cs.revoke(a);
            if cs.get(b).is_some() || cs.gen_of(b) == gen_b {
                ok = false; // child must be gone AND its generation bumped
            }
        } else {
            ok = false;
        }
    } else {
        ok = false;
    }

    // (5) CORE-3 zero-on-retype — the single most security-relevant `retype` invariant
    // (stops cross-tenant secret leakage). Poison the untyped backing, retype over it, and
    // assert the new object's bytes are ALL zero. Fresh CSpace at `base` (cs is done above).
    {
        let mut cs2 = CapSpace::with_root_untyped(base, 64 * 1024);
        unsafe { core::ptr::write_bytes(base as *mut u8, 0xAA, 4096) };
        if let Ok(f2) = cs2.retype(0, ObjType::Frame, 1024) {
            let fb = cs2.get(f2).map(|c| c.base).unwrap_or(0);
            let leaked = (0..1024).any(|i| unsafe { core::ptr::read_volatile((fb + i) as *const u8) } != 0);
            if fb == 0 || leaked {
                ok = false; // stale poison survived the retype scrub -> cross-tenant leak
            }
        } else {
            ok = false;
        }
    }

    // (6) transitive revoke of a >1-level tree: revoke(A) must delete B AND C (a→b→c),
    // proving the CDT teardown reaches the whole subtree, not just direct children.
    {
        let mut cs3 = CapSpace::with_root_untyped(base + 0x1_0000, 64 * 1024);
        if let Ok(a) = cs3.retype(0, ObjType::Untyped, 32 * 1024) {
            if let Ok(b) = cs3.retype(a, ObjType::Untyped, 8 * 1024) {
                if let Ok(c) = cs3.retype(b, ObjType::Frame, 1024) {
                    let _ = cs3.revoke(a);
                    if cs3.get(b).is_some() || cs3.get(c).is_some() {
                        ok = false; // a deep descendant survived a revoke of its ancestor
                    }
                } else {
                    ok = false;
                }
            } else {
                ok = false;
            }
        } else {
            ok = false;
        }
    }

    ok
}
