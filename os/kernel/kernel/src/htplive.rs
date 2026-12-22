// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The HTP v2 node on a live NIC, and the owner's "Add a device" API (spec section 8). BENCH, never shipped.
//!
//! Two builds of the same node:
//! - **QEMU** (feature `htplive`): the Mission Control loop of `mcserve::run`, a TEST SRK and a TEST entropy stream,
//!   the gate `[P-htp-live]`. It pulls `securechannel-selftest`, which cannot build with `cm5` (entropy.rs).
//! - **CM5** (feature `htpcm5` with `cm5`): the access point loop. The seal key is the device SRK (HBoot's seal
//!   handoff) and the entropy the fail-closed TRNG (`MetalEntropy<HwTrng>`); with either missing the node does not
//!   start and the console says which. No self-test, no TEST SRK and no TEST entropy is compiled in. Storage needs
//!   bench `htpstorcm5` as well (the storage service's turn in the AP loop on the eMMC storage volume, storsvc.rs
//!   `cm5_live_*`); without it, or while the volume holds no open store, a confirmed device's storage frame is
//!   counted and dropped, its command ends at the device's own timeout, and the list says `"storage":false`.
//!
//! ```text
//! NIC ─▶ mcserve loop ─ udp4 :7654 ─▶ htplive::on_frame ─▶ htpstor::Stor::datagram ─▶ (storsvc::on_session)
//! NIC ◀─ mcserve loop ◀─ udp4 frames ◀─ htplive::poll  ◀─ Stor::flush / tick ◀─────── (storsvc's session frames)
//! owner ─ /api/htp/pair, /api/htp/devices[/<id>/confirm|remove] ─▶ htplive::api
//! ```
//!
//! - **One UDP port, 7654** (spec section 2). The QEMU Mission Control loop has no control-plane responder on it.
//! - **The node's static keys** come from `htpkeys::load_or_create`: random, sealed in the owner journal. QEMU has
//!   no SRK and no TRNG, so there the seal key is a TEST SRK and the entropy a labelled TEST stream
//!   (`entropy::TestEntropy`). Those two are the only TEST parts; the CM5 takes the SRK and the TRNG.
//! - **Storage** goes through the storage service's session path (`storsvc::on_session` / `take_session_frames`);
//!   the live RAM volume is formatted at start.
//! - **The API** sits behind the owner session (http.rs answers 401 first). Writes also need this device's Origin
//!   and the session's CSRF header, as every owner write. A device's id is `htpstor::device_id` of its key, as 16
//!   hex digits.
#[cfg(all(not(feature = "cm5"), not(feature = "htplive")))]
compile_error!("`htpcm5` alone is the CM5 half of the live HTP v2 node (device SRK, TRNG). On QEMU build `htplive`.");
#[cfg(feature = "htplive")]
use crate::entropy::TestEntropy;
/// The node's entropy: the fail-closed TRNG on the CM5, the labelled TEST stream on QEMU.
#[cfg(feature = "cm5")]
type Ent = crate::entropy::MetalEntropy<crate::entropy::HwTrng>;
#[cfg(not(feature = "cm5"))]
type Ent = TestEntropy;
use crate::htpnode::{Fresh, Node, Peer};
use crate::htpstor::{device_id, State, Stor};
use crate::mcstate::JsonBuf;
use crate::securechannel::entropy::EntropySource;
use crate::securechannel::{ResponderRandomness, ResponderStatic};
use hal::storabi::{udp4_in, udp4_out, Udp4Path};
use crate::securechannel::Suite;
use htp_wire::pair::{Endpoint, Invite, NodeKeys as WireKeys, CODE_LEN, WINDOW_MS};

/// The node's HTP v2 port (spec section 2).
pub const PORT: u16 = 7654;
/// TEST: QEMU has no SRK; the node keys are sealed under this.
#[cfg(feature = "htplive")]
const TEST_SRK: [u8; 32] = [0x51; 32];
const DMAX: usize = 1600;
const QN: usize = 32;

/// What stands in when the entropy source refuses a value the table cannot do without (a session index, the
/// cookie key): SHA-256 of a secret drawn when the node started and a counter. Never a constant, never zeros.
/// A handshake's own randomness has no stand-in: no entropy, no handshake.
struct Spare {
    secret: [u8; 32],
    n: u64,
}
impl Spare {
    fn next(&mut self) -> [u8; 32] {
        let mut b = [0u8; 40];
        b[..32].copy_from_slice(&self.secret);
        b[32..].copy_from_slice(&self.n.to_le_bytes());
        self.n += 1;
        let h = boot_abi::sha256::digest(&b);
        b.fill(0);
        h
    }
}

/// Fresh values for the session table from a fail-closed entropy source.
struct LiveFresh<'a>(&'a mut dyn EntropySource, &'a mut Spare);
impl Fresh for LiveFresh<'_> {
    fn responder(&mut self) -> Option<ResponderRandomness> {
        ResponderRandomness::from_entropy(self.0).ok()
    }
    fn index(&mut self) -> u32 {
        let mut b = [0u8; 4];
        if self.0.fill(&mut b).is_err() {
            b.copy_from_slice(&self.1.next()[..4]);
        }
        u32::from_le_bytes(b) | 1
    }
    fn cookie_key(&mut self) -> [u8; 32] {
        let mut b = [0u8; 32];
        if self.0.fill(&mut b).is_err() {
            b = self.1.next();
        }
        b
    }
}

/// A ring of datagrams (the node's, to the wire) or of frames (the self-test's capture).
struct Ring {
    d: [[u8; DMAX]; QN],
    n: [u16; QN],
    to: [Peer; QN],
    head: usize,
    tail: usize,
    lost: u32,
}
impl Ring {
    const fn new() -> Ring {
        Ring { d: [[0; DMAX]; QN], n: [0; QN], to: [Peer { addr: [0; 16], len: 0, port: 0 }; QN], head: 0, tail: 0, lost: 0 }
    }
    fn push(&mut self, to: &Peer, b: &[u8]) {
        if self.tail - self.head == QN || b.len() > DMAX {
            self.lost += 1;
            return;
        }
        let i = self.tail % QN;
        self.d[i][..b.len()].copy_from_slice(b);
        self.n[i] = b.len() as u16;
        self.to[i] = *to;
        self.tail += 1;
    }
    fn pop(&mut self, out: &mut [u8; DMAX]) -> Option<(Peer, usize)> {
        if self.head == self.tail {
            return None;
        }
        let i = self.head % QN;
        let n = self.n[i] as usize;
        out[..n].copy_from_slice(&self.d[i][..n]);
        self.head += 1;
        Some((self.to[i], n))
    }
}

static mut OUT: Ring = Ring::new();
fn out() -> &'static mut Ring {
    // SAFETY: core 0 only (the serving loop, or the boot self-test before it).
    unsafe { &mut *core::ptr::addr_of_mut!(OUT) }
}
fn push(to: &Peer, b: &[u8]) {
    out().push(to, b)
}

/// The live node.
pub struct Live {
    pub stor: Stor,
    keys: ResponderStatic,
    wire: WireKeys,
    ent: Ent,
    spare: Spare,
    ip: [u8; 4],
    /// The link-layer address each peer last wrote from (replies go back to it; no ARP).
    macs: [([u8; 4], [u8; 6]); 8],
    mi: usize,
    /// When the open window ends (loop ms), 0 if none was opened.
    pub window_until: i64,
}

impl Live {
    /// The node: its static keys loaded from the owner journal (sealed under `srk`), or made from `ent` and
    /// written there. None: the entropy source refused, or the journal refused the new keys.
    pub fn new(now_ms: i64, ip: [u8; 4], srk: &[u8; 32], mut ent: Ent) -> Option<Live> {
        let mut spare = Spare { secret: [0; 32], n: 0 };
        ent.fill(&mut spare.secret).ok()?;
        let keys = crate::htpkeys::load_or_create(srk, &mut ent, &mut |r| crate::ownerapi::append_paired(r))?;
        let p = keys.public();
        let mut wire = WireKeys { x25519: p.x_pk(), mlkem_ek: [0; htp_wire::pair::MLKEM_EK_LEN] };
        wire.mlkem_ek.copy_from_slice(p.k_ek_bytes());
        let node = Node::new(&mut LiveFresh(&mut ent, &mut spare), 8, 2, now_ms);
        Some(Live { stor: Stor::new(node), keys, wire, ent, spare, ip, macs: [([0; 4], [0; 6]); 8], mi: 0, window_until: 0 })
    }

    /// TEST (QEMU): the node on the TEST SRK and a labelled TEST entropy stream.
    #[cfg(feature = "htplive")]
    fn test(now_ms: i64, ip: [u8; 4], label: &[u8]) -> Option<Live> {
        Live::new(now_ms, ip, &TEST_SRK, TestEntropy::from_label(label))
    }

    fn note_mac(&mut self, ip: [u8; 4], mac: [u8; 6]) {
        if let Some(m) = self.macs.iter_mut().find(|m| m.0 == ip) {
            m.1 = mac;
            return;
        }
        self.macs[self.mi % 8] = (ip, mac);
        self.mi += 1;
    }

    /// A frame that passed the loop's ingress verdict. True if it was for the node's port.
    pub fn on_frame(&mut self, frame: &[u8], now_ms: i64) -> bool {
        let ip = self.ip;
        let Some((src, sport, payload)) = udp4_in(frame, &ip, PORT) else { return false };
        self.note_mac(src, [frame[6], frame[7], frame[8], frame[9], frame[10], frame[11]]);
        let (stor, keys, ent, spare) = (&mut self.stor, &self.keys, &mut self.ent, &mut self.spare);
        stor.datagram(now_ms, Peer::v4(src, sport), payload, keys, &|_: &[u8; 32]| false, &mut LiveFresh(ent, spare), &mut push);
        true
    }

    /// After the storage service ran: its session frames sealed, the timers, every datagram owed sent as a frame
    /// through `send` (the loop's egress verdict). Returns the frames sent.
    pub fn poll(&mut self, now_ms: i64, mac: [u8; 6], send: &mut dyn FnMut(&[u8]) -> bool) -> u32 {
        self.stor.flush(now_ms, &mut push);
        let (stor, ent, spare) = (&mut self.stor, &mut self.ent, &mut self.spare);
        stor.tick(now_ms, &mut LiveFresh(ent, spare), &mut push);
        let mut d = [0u8; DMAX];
        let mut f = [0u8; DMAX + 64];
        let mut sent = 0;
        let ip = self.ip;
        while let Some((to, n)) = out().pop(&mut d) {
            if to.len != 4 {
                continue;
            }
            let dst = [to.addr[0], to.addr[1], to.addr[2], to.addr[3]];
            let Some(&(_, dmac)) = self.macs.iter().find(|m| m.0 == dst) else { continue };
            let p = Udp4Path { dst_mac: &dmac, src_mac: &mac, src_ip: &ip, dst_ip: &dst, src_port: PORT, dst_port: to.port, ident: sent as u16 };
            if let Some(len) = udp4_out(&p, &d[..n], &mut f) {
                if send(&f[..len]) {
                    sent += 1;
                }
            }
        }
        sent
    }

    /// "Add a device": a fresh one-time code, the window open for ten minutes. The invite (the QR code's bytes).
    pub fn open_window(&mut self, now_ms: i64, out: &mut [u8]) -> Option<usize> {
        let mut code = [0u8; CODE_LEN];
        self.ent.fill(&mut code).ok()?;
        self.stor.node.open_pairing(code, &self.wire, now_ms);
        self.window_until = now_ms + WINDOW_MS;
        let mut addr = [0u8; 16];
        addr[..4].copy_from_slice(&self.ip);
        let inv = Invite { keys_hash: self.wire.hash(), code, endpoints: [Some(Endpoint { addr, len: 4, port: PORT }), None, None, None] };
        let n = inv.encode(out).ok();
        code.fill(0);
        n
    }

    /// The key of the device with this id: one the store holds (pending or confirmed), or one the journal keeps.
    fn key_of(&self, id: u64) -> Option<[u8; 32]> {
        if let Some(d) = self.stor.devices.borrow().iter().find(|d| device_id(&d.key) == id) {
            return Some(d.key);
        }
        let mut k = None;
        crate::htppaired::for_each(&mut |p| {
            let h = p.id.handle();
            if k.is_none() && device_id(&h) == id {
                k = Some(h);
            }
        });
        k
    }

    /// The owner confirms a pending device. False: no such device.
    pub fn confirm(&mut self, id: u64) -> bool {
        match self.key_of(id) {
            Some(k) => self.stor.confirm(&k),
            None => false,
        }
    }

    /// The owner removes a device: `CLOSE` reason 1 in its sessions, the key forgotten. False: no such device.
    pub fn remove(&mut self, id: u64, now_ms: i64) -> bool {
        match self.key_of(id) {
            Some(k) => self.stor.revoke(now_ms, &k, &mut push),
            None => false,
        }
    }

    /// `GET /api/htp/devices`.
    pub fn render(&self, now_ms: i64, w: &mut JsonBuf) {
        use core::fmt::Write;
        let open = self.stor.node.pairing_open(now_ms);
        let _ = write!(w, "{{\"port\":{},\"window_open\":{},\"expires_ms\":", PORT, open);
        if open {
            let _ = write!(w, "{}", self.window_until);
        } else {
            w.raw("null");
        }
        let _ = write!(w, ",\"storage\":{},\"sessions\":{},\"pending\":[", crate::htpstor::storage_on(), self.stor.node.sessions());
        let devs = self.stor.devices.borrow();
        let mut first = true;
        for d in devs.iter() {
            if let State::Pending(since) = d.state {
                w.raw(if first { "" } else { "," });
                first = false;
                let _ = write!(w, "{{\"id\":\"{:016x}\",\"name\":", device_id(&d.key));
                w.string(d.name());
                let _ = write!(w, ",\"suite\":\"{}\",\"since_ms\":{}}}", suite(d.who.suite()), since);
            }
        }
        w.raw("],\"confirmed\":[");
        let mut first = true;
        crate::htppaired::for_each(&mut |p| {
            w.raw(if first { "" } else { "," });
            first = false;
            let _ = write!(w, "{{\"id\":\"{:016x}\",\"name\":", device_id(&p.id.handle()));
            w.string(p.name());
            let _ = write!(w, ",\"suite\":\"{}\"}}", suite(p.id.suite()));
        });
        // confirmed in RAM but not kept (the journal refused the write): still listed
        for d in devs.iter().filter(|d| d.state == State::Enrolled && !crate::htppaired::known(&d.key)) {
            w.raw(if first { "" } else { "," });
            first = false;
            let _ = write!(w, "{{\"id\":\"{:016x}\",\"name\":", device_id(&d.key));
            w.string(d.name());
            let _ = write!(w, ",\"suite\":\"{}\",\"kept\":false}}", suite(d.who.suite()));
        }
        w.raw("]}");
    }
}

fn suite(s: Suite) -> &'static str {
    match s {
        Suite::Ed25519 => "ed25519",
        Suite::P256 => "p256",
    }
}

// ---- the serving loop's node ----

// The node and whether it is up, apart: an `Option<Live>` that is `None` is not all zeros, and would put the whole
// table into the image's data.
static mut LIVE: core::mem::MaybeUninit<Live> = core::mem::MaybeUninit::uninit();
static mut UP: bool = false;
fn live() -> Option<&'static mut Live> {
    // SAFETY: core 0 only, the serving loop; `UP` is set after `LIVE` was written (`set_live`).
    unsafe {
        if UP {
            Some((*core::ptr::addr_of_mut!(LIVE)).assume_init_mut())
        } else {
            None
        }
    }
}
/// Install the node (once, before the loop), or none.
fn set_live(l: Option<Live>) {
    // SAFETY: core 0, before the loop. A node installed before is not dropped: it holds nothing to release.
    unsafe {
        UP = false;
        if let Some(l) = l {
            (*core::ptr::addr_of_mut!(LIVE)).write(l);
            UP = true;
        }
    }
}

/// Start the node on the loop's address (once, before the loop; after `storsvc::live_init`). QEMU.
#[cfg(feature = "htplive")]
pub fn live_init(now_ms: i64, ip: [u8; 4]) {
    let vol = crate::storsvc::htplive_volume(now_ms as u64);
    let l = Live::test(now_ms, ip, b"HTP2-live-qemu-TEST");
    arch_aarch64::_print(format_args!(" [HTP-LIVE] HTP v2 node on UDP {} (bench htplive, QEMU, TEST SRK and TEST entropy): {}; storage volume formatted={}\n",
        PORT, if l.is_some() { "up" } else { "FAILED (no keys)" }, vol));
    set_live(l);
}

/// The CM5: start the node on the access point's address (once, after the owner journal is installed and
/// replayed). The seal key is the device SRK and the entropy the TRNG after its health check. Without either the
/// node does not start: UDP 7654 answers nobody and the API answers 503. The console line says which.
#[cfg(feature = "cm5")]
pub fn cm5_init(srk: Option<[u8; 32]>, now_ms: i64, ip: [u8; 4]) {
    let r = match srk {
        None => Err("no device SRK (HBoot gave no seal handoff)"),
        Some(mut k) => {
            let mut ent = crate::entropy::MetalEntropy::new(crate::entropy::HwTrng::new());
            let r = if ent.health_check().is_err() {
                Err("the TRNG failed its health check")
            } else {
                Live::new(now_ms, ip, &k, ent).ok_or("no node keys (the TRNG refused, or the owner journal refused the new keys)")
            };
            k.fill(0);
            r
        }
    };
    let kept = crate::ownerapi::htp_keys_persist();
    match &r {
        Ok(l) => {
            let h = l.wire.hash();
            arch_aarch64::_print(format_args!(" [HTP-LIVE] HTP v2 node on UDP {} (bench htpcm5, device SRK, TRNG): up on {}.{}.{}.{}; node keys hash {:02x}{:02x}{:02x}{:02x}.., {} journal record(s), {}; storage: {}\n",
                PORT, ip[0], ip[1], ip[2], ip[3], h[0], h[1], h[2], h[3], crate::htpkeys::journal_count(),
                if kept { "kept in the owner journal on the DataVolume" } else { "RAM journal only: new keys at the next boot" },
                if cfg!(feature = "htpstorcm5") { "the eMMC storage volume, see [STOR-LIVE]" } else { "not wired in this build (a storage frame is dropped)" }));
        }
        Err(why) => arch_aarch64::_print(format_args!(" [HTP-LIVE] HTP v2 node NOT started (bench htpcm5): {}\n", why)),
    }
    set_live(r.ok());
}

/// The CM5 loop's clock as the node last saw it (`poll` runs every iteration; a frame between two turns takes it).
#[cfg(feature = "cm5")]
static mut NOW_MS: u64 = 0;

/// The CM5: a client's IPv4 frame for the access point's address, after the lease binding and the LAN verdict
/// (`apcore::client4`). True if it was for the node's port (consumed).
#[cfg(feature = "cm5")]
pub fn on_lan(frame: &[u8], ip: &[u8; 4]) -> bool {
    // SAFETY: core 0 only, the serving loop.
    on_frame(frame, *ip, unsafe { NOW_MS })
}

/// A frame for the node's port (after the ingress verdict). True if consumed.
pub fn on_frame(frame: &[u8], ip: [u8; 4], now_ms: u64) -> bool {
    match live() {
        Some(l) => {
            l.ip = ip;
            l.on_frame(frame, now_ms as i64)
        }
        None => false,
    }
}

/// The node's turn, after the storage service's.
pub fn poll(now_ms: u64, mac: [u8; 6], send: &mut dyn FnMut(&[u8]) -> bool) {
    #[cfg(feature = "cm5")]
    // SAFETY: core 0 only, the serving loop.
    unsafe {
        NOW_MS = now_ms
    };
    if let Some(l) = live() {
        l.poll(now_ms as i64, mac, send);
    }
}

// ---- the owner's API (http.rs calls this once the session is checked) ----

fn reply(scratch: &mut [u8], status: u16, f: impl FnOnce(&mut JsonBuf)) -> crate::http::Response {
    let mut w = JsonBuf::new(scratch);
    f(&mut w);
    let (len, over) = (w.len, w.overflow);
    let (status, len) = if over {
        let mut w = JsonBuf::new(scratch);
        w.raw("{\"error\":\"response too large\"}");
        (500, w.len)
    } else {
        (status, len)
    };
    crate::http::Response { status, ctype: "application/json", body: crate::http::Body::Scratch(len), location: None, set_cookie: None }
}

fn hex(b: &[u8], w: &mut JsonBuf) {
    use core::fmt::Write;
    for x in b {
        let _ = write!(w, "{:02x}", x);
    }
}

/// What an API call asks: `None` for a path that is not the node's.
pub enum Ask {
    Pair,
    Devices,
    Confirm(Option<u64>),
    Remove(Option<u64>),
    /// `GET /api/htp/storage`: the store behind the sessions' storage frames.
    Storage,
    /// `POST /api/htp/storage/format`: format a volume that holds no store (the CM5's live storage only).
    Format,
    Bad,
}

pub fn ask(path: &str, post: bool, get: bool) -> Option<Ask> {
    let rest = path.strip_prefix("/api/htp/")?;
    Some(match (rest, post, get) {
        ("pair", true, _) => Ask::Pair,
        ("devices", _, true) => Ask::Devices,
        ("storage", _, true) => Ask::Storage,
        ("storage/format", true, _) => Ask::Format,
        _ => match rest.strip_prefix("devices/").and_then(|r| r.split_once('/')) {
            Some((id, "confirm")) if post => Ask::Confirm(parse_id(id)),
            Some((id, "remove")) if post => Ask::Remove(parse_id(id)),
            _ => Ask::Bad,
        },
    })
}

fn parse_id(s: &str) -> Option<u64> {
    if s.len() != 16 {
        return None;
    }
    u64::from_str_radix(s, 16).ok()
}

/// The owner's routes. `None`: not a route of the node.
pub fn api(req: &crate::httpreq::Req, now_ms: u64, scratch: &mut [u8]) -> Option<crate::http::Response> {
    let a = ask(req.path, req.post, req.get)?;
    let now = now_ms as i64;
    if req.post && (!crate::actionapi::origin_ok(req.origin, req.host) || !crate::mcauth::csrf_ok(req.session, req.csrf)) {
        return Some(reply(scratch, 403, |w| w.raw("{\"error\":\"refused\",\"message\":\"Refused: this request did not come from this device's page with the session's CSRF header (X-HQ-CSRF).\"}")));
    }
    let Some(l) = live() else {
        return Some(reply(scratch, 503, |w| w.raw("{\"error\":\"the HTP v2 node is not running\"}")));
    };
    Some(match a {
        Ask::Pair => {
            let mut inv = [0u8; 256];
            match l.open_window(now, &mut inv) {
                Some(n) => reply(scratch, 200, |w| {
                    use core::fmt::Write;
                    w.raw("{\"invite\":\"");
                    hex(&inv[..n], w);
                    let _ = write!(w, "\",\"expires_ms\":{},\"port\":{}}}", l.window_until, PORT);
                }),
                None => reply(scratch, 503, |w| w.raw("{\"error\":\"no pairing code: the entropy source refused\"}")),
            }
        }
        Ask::Devices => reply(scratch, 200, |w| l.render(now, w)),
        Ask::Storage => reply(scratch, 200, storage_render),
        Ask::Format => match storage_format(now_ms) {
            Ok(generation) => reply(scratch, 200, |w| {
                use core::fmt::Write;
                let _ = write!(w, "{{\"ok\":true,\"generation\":{}}}", generation);
            }),
            Err(why) => reply(scratch, 409, |w| {
                w.raw("{\"error\":\"not formatted\",\"message\":");
                w.string(why);
                w.raw("}");
            }),
        },
        Ask::Confirm(Some(id)) if l.confirm(id) => reply(scratch, 200, |w| w.raw("{\"ok\":true}")),
        Ask::Remove(Some(id)) if l.remove(id, now) => reply(scratch, 200, |w| w.raw("{\"ok\":true}")),
        Ask::Confirm(_) | Ask::Remove(_) => reply(scratch, 404, |w| w.raw("{\"error\":\"no such device\"}")),
        Ask::Bad => reply(scratch, 404, |w| w.raw("{\"error\":\"not found\"}")),
    })
}

/// `GET /api/htp/storage`: on the CM5 with live storage the volume, the store and the service's turn; elsewhere
/// only whether storage frames are taken.
fn storage_render(w: &mut JsonBuf) {
    #[cfg(all(feature = "htpstorcm5", feature = "cm5"))]
    crate::storsvc::cm5_live_render(w);
    #[cfg(not(all(feature = "htpstorcm5", feature = "cm5")))]
    {
        use core::fmt::Write;
        let _ = write!(w, "{{\"volume\":{},\"open\":{}}}", crate::htpstor::STORAGE, crate::htpstor::storage_on());
    }
}

/// `POST /api/htp/storage/format`: the owner formats a volume that holds NO store. Refused when a store is there,
/// and where there is no volume the owner could format (QEMU's RAM volume is formatted at start).
fn storage_format(now_ms: u64) -> Result<u64, &'static str> {
    #[cfg(all(feature = "htpstorcm5", feature = "cm5"))]
    return crate::storsvc::cm5_live_format(now_ms);
    #[cfg(not(all(feature = "htpstorcm5", feature = "cm5")))]
    {
        let _ = now_ms;
        Err("this build has no volume the owner formats")
    }
}

// ---- [P-htp-live] ----

#[cfg(feature = "htplive")]
static mut CAP: Ring = Ring::new();

/// `[P-htp-live]` — the live path, frame by frame: a device with its own library (hsp_link `Pairing`, `Device`,
/// suite 1 TEST key) talks to the node through Ethernet frames on UDP 7654 (`on_frame` / `poll`), and the owner
/// works through the API's helpers. (a) the node's keys are made once and loaded again; (b) no window: a key request
/// gets nothing; (c) "Add a device" (the invite decodes; its keys hash matches); the key answer is as long as the
/// request and matches; (d) the code opens a session, the device pending under its name in the list; (e) pending:
/// a command ends at the node's WAIT; (f) the owner confirms by id: listed confirmed, the command is answered by the
/// storage service; (g) an unknown id is refused; (h) the owner removes it: CLOSE reason 1, the device stops.
#[cfg(feature = "htplive")]
pub fn selftest() -> bool {
    use hsp_link::device::Device;
    use hsp_link::pairing::Pairing;
    use hsp_wire::Writer;

    const NODE_IP: [u8; 4] = [10, 99, 7, 1];
    const NODE_MAC: [u8; 6] = [0x02, 0x99, 7, 0, 0, 1];
    const DEV_IP: [u8; 4] = [10, 99, 7, 0x22];
    const DEV_MAC: [u8; 6] = [0x02, 0x99, 7, 0, 0, 0x22];
    const DEV_PORT: u16 = 51_022;
    fn cap() -> &'static mut Ring {
        // SAFETY: core 0, the boot self-tests.
        unsafe { &mut *core::ptr::addr_of_mut!(CAP) }
    }

    crate::htppaired::journal_reset();
    crate::htpkeys::journal_reset();
    crate::ownerapi::install_ram(&[0x4c; 32]);
    let mut now: i64 = 40_000_000;
    let vol = crate::storsvc::htplive_volume(now as u64);
    // (a) the node's keys: made and written to the journal, then loaded again by the next node
    let Some(mut l) = Live::test(now, NODE_IP, b"HTP2-live-selftest") else {
        arch_aarch64::_print(format_args!(" [P-htp-live] FAIL — no node keys\n"));
        return false;
    };
    let pub1 = l.keys.public().x_pk();
    let made = crate::htpkeys::journal_count() == 1;
    let again = Live::test(now, NODE_IP, b"HTP2-live-selftest-2").is_some_and(|m| m.keys.public().x_pk() == pub1);
    let keys_kept = made && again && crate::htpkeys::journal_count() == 1;

    // the device's datagram to the node, as a frame; the node's frames back, captured, then handed out
    let to_node = |l: &mut Live, d: &[u8], now: i64| {
        let mut f = [0u8; DMAX + 64];
        let p = Udp4Path { dst_mac: &NODE_MAC, src_mac: &DEV_MAC, src_ip: &DEV_IP, dst_ip: &NODE_IP, src_port: DEV_PORT, dst_port: PORT, ident: 7 };
        let n = udp4_out(&p, d, &mut f).unwrap_or(0);
        l.on_frame(&f[..n], now)
    };
    let turn_node = |l: &mut Live, now: i64| {
        crate::storsvc::htplive_turn(now as u64);
        l.poll(now, NODE_MAC, &mut |f| {
            cap().push(&Peer::v4(DEV_IP, DEV_PORT), f);
            true
        })
    };
    // the node's datagrams to the device (frames unwrapped: they must be addressed to it, from the node's port)
    let from_node = |f: &mut dyn FnMut(&[u8])| {
        let mut b = [0u8; DMAX];
        while let Some((_, n)) = cap().pop(&mut b) {
            let ok = b[0..6] == DEV_MAC && b[6..12] == NODE_MAC && b[34..36] == PORT.to_be_bytes();
            if let (true, Some((src, _, pl))) = (ok, udp4_in(&b[..n], &DEV_IP, DEV_PORT)) {
                if src == NODE_IP {
                    f(pl);
                }
            }
        }
    };

    // (b) no window: a key request gets nothing
    let mut inv = [0u8; 256];
    let invite_n = l.open_window(now, &mut inv);
    let pairing = invite_n.and_then(|n| Pairing::scan(&inv[..n]).ok());
    l.stor.node.close_pairing();
    l.window_until = 0;
    let mut kreq = [0u8; htp_wire::pair::KEY_DATAGRAM];
    let kn = pairing.as_ref().and_then(|p| p.request(&mut kreq)).unwrap_or(0);
    let consumed = to_node(&mut l, &kreq[..kn], now);
    turn_node(&mut l, now);
    let mut answers = 0;
    from_node(&mut |_| answers += 1);
    let silent = kn > 0 && consumed && answers == 0;
    // (c) "Add a device" over the API helper: a fresh code, the invite decodes, its keys answer as long as asked
    now += 1_000;
    let n2 = l.open_window(now, &mut inv);
    let pairing = n2.and_then(|n| Pairing::scan(&inv[..n]).ok());
    let mut probe = [0u8; 1024];
    let listed_open = {
        let mut w = JsonBuf::new(&mut probe);
        l.render(now, &mut w);
        let s = core::str::from_utf8(w.bytes()).unwrap_or("");
        s.contains("\"window_open\":true") && s.contains("\"pending\":[]")
    };
    let kn = pairing.as_ref().and_then(|p| p.request(&mut kreq)).unwrap_or(0);
    to_node(&mut l, &kreq[..kn], now);
    turn_node(&mut l, now);
    let (mut got, mut alen) = (None, 0);
    from_node(&mut |d| {
        alen = d.len();
        got = pairing.as_ref().and_then(|p| p.keys(d).ok());
    });
    let keys_ok = listed_open && got.is_some() && alen == kn && kn > 0;
    // (d) the code opens a session; the device is pending under its name
    let kp = htp_noise::KeyPair::from_seed(ed25519_compact::Seed::new([0x71; 32]));
    let pk: [u8; 32] = *kp.pk;
    let id = device_id(&pk);
    let mut ent = TestEntropy::from_label(b"HTP2-live-selftest-device");
    let mut opened = false;
    if let (Some(p), Some(k)) = (pairing.as_ref(), got.as_ref()) {
        if let Ok(mut h) = p.hello(&kp, k, &mut ent, 0x0707, "Live phone") {
            for k in 0..5 {
                let mut ds = [[0u8; DMAX]; 4];
                let mut dn = [0usize; 4];
                let mut c = 0;
                let mut emit = |d: &[u8]| {
                    if c < 4 && d.len() <= DMAX {
                        ds[c][..d.len()].copy_from_slice(d);
                        dn[c] = d.len();
                        c += 1;
                    }
                    true
                };
                if k == 0 {
                    h.datagrams(&mut emit);
                } else {
                    h.resend(now, &mut emit);
                }
                for i in 0..c {
                    to_node(&mut l, &ds[i][..dn[i]], now);
                }
                turn_node(&mut l, now);
                let mut pl = [0u8; 256];
                from_node(&mut |d| opened |= matches!(h.receive(now, d, &mut pl), Ok(Some(_))));
                if opened {
                    break;
                }
                now += 1_000;
            }
        }
    }
    let listed = |l: &Live, now: i64, probe: &mut [u8], want: &str| {
        let mut w = JsonBuf::new(probe);
        l.render(now, &mut w);
        core::str::from_utf8(w.bytes()).unwrap_or("").contains(want)
    };
    let mut want = [0u8; 160];
    let want_s = {
        use core::fmt::Write;
        let mut w = JsonBuf::new(&mut want);
        let _ = write!(w, "\"id\":\"{:016x}\",\"name\":\"Live phone\",\"suite\":\"ed25519\"", id);
        let n = w.len;
        n
    };
    let want_str = core::str::from_utf8(&want[..want_s]).unwrap_or("?");
    let pending_listed = listed(&l, now, &mut probe, &alloc_free_concat("\"pending\":[{", want_str));
    let paired = opened && l.stor.stats.pending == 1 && pending_listed;

    // (e)/(f) a command: refused while pending (the node's WAIT ends it), answered once the owner confirms
    let mut served = false;
    let mut waited = false;
    let mut confirmed_listed = false;
    let mut removed = false;
    let mut unknown = false;
    if let Some(k) = got.as_ref() {
        let mut dev = Device::new(&kp, k.node());
        // SAFETY: core 0; these buffers are the self-test's.
        let (req, ans) = unsafe { &mut *core::ptr::addr_of_mut!(BUFS) };
        let mut command = |l: &mut Live, dev: &mut Device, now: &mut i64| -> Option<usize> {
            for _ in 0..200 {
                if dev.connected(*now) && !dev.busy() {
                    break;
                }
                exchange(l, dev, &mut ent, &mut req[..], &mut ans[..], 0, *now, &to_node, &turn_node, &from_node);
                *now += 50;
            }
            let m = {
                let mut w = Writer::new(&mut req[..]);
                w.map(5);
                for (k, v) in [(0u64, 1u64), (1, 0x30), (2, 1), (3, 1)] {
                    w.uint(k);
                    w.uint(v);
                }
                w.uint(5);
                w.map(2);
                w.uint(0);
                w.uint(99);
                w.uint(1);
                w.uint(0);
                w.finish().map_or(0, |b| b.len())
            };
            dev.begin(m, m).ok()?;
            for _ in 0..3000 {
                if let Some(a) = exchange(l, dev, &mut ent, &mut req[..], &mut ans[..], m, *now, &to_node, &turn_node, &from_node) {
                    return Some(a);
                }
                if dev.pending() && !dev.busy() {
                    return None;
                }
                *now += 10;
            }
            None
        };
        let fp = l.stor.stats.frames_pending;
        let r0 = command(&mut l, &mut dev, &mut now);
        waited = r0.is_none() && dev.pending() && l.stor.stats.frames_pending > fp && l.stor.stats.waits >= 1;
        let ok = l.confirm(id);
        confirmed_listed = ok && listed(&l, now, &mut probe, &alloc_free_concat("\"confirmed\":[{", want_str)) && listed(&l, now, &mut probe, "\"pending\":[]");
        let fi = l.stor.stats.frames_out;
        let r1 = command(&mut l, &mut dev, &mut now);
        served = r1.is_some() && !dev.pending() && l.stor.stats.frames_out > fi;
        // (g) an unknown id
        unknown = !l.confirm(id ^ 1) && !l.remove(id ^ 1, now);
        // (h) removed: CLOSE reason 1, the device stops
        let c5 = l.stor.stats.closed[5];
        let gone = l.remove(id, now);
        for _ in 0..4 {
            now += 50;
            let _ = exchange(&mut l, &mut dev, &mut ent, &mut req[..], &mut ans[..], 0, now, &to_node, &turn_node, &from_node);
        }
        removed = gone && dev.revoked() && l.stor.stats.closed[5] > c5 && listed(&l, now, &mut probe, "\"confirmed\":[]");
    }
    crate::htppaired::journal_reset();
    crate::htpkeys::journal_reset();
    let pass = vol && keys_kept && silent && keys_ok && paired && waited && confirmed_listed && served && unknown && removed;
    let st = l.stor.stats;
    arch_aarch64::_print(format_args!(
        " [P-htp-live] {} — the HTP v2 node on a NIC's frames (UDP {}, bench htplive, QEMU; TEST SRK + TEST entropy) and the owner's \"Add a device\" helpers, a suite-1 device with its own library (hsp_link Pairing + Device): volume formatted={} | (a) node keys made once, loaded again={} | (b) no window, a key request gets nothing={} | (c) Add a device: invite decodes, key answer as long as the request and matching={} | (d) the code opens a session, listed pending by id and name={} | (e) pending: a command ends at WAIT={} | (f) confirmed by id: listed confirmed, the command answered={}/{} | (g) unknown id refused={} | (h) removed: CLOSE reason 1, the device stops={} | opened={} pending={} confirmed={} revoked={} kept={} unkept={} waits={} frames in/out={}/{} lost={}\n",
        if pass { "PASS" } else { "FAIL" }, PORT, vol, keys_kept, silent, keys_ok, paired, waited, confirmed_listed, served, unknown, removed,
        st.opened, st.pending, st.confirmed, st.revoked, st.kept, st.unkept, st.waits, st.frames_in, st.frames_out, out().lost + cap().lost
    ));
    pass
}

#[cfg(feature = "htplive")]
static mut BUFS: ([u8; hsp_link::STREAM_MAX], [u8; hsp_link::STREAM_MAX]) = ([0; hsp_link::STREAM_MAX], [0; hsp_link::STREAM_MAX]);

#[cfg(feature = "htplive")]
/// `a` followed by `b`, in a fixed buffer (no allocation in the self-test's checks).
fn alloc_free_concat(a: &str, b: &str) -> StrBuf {
    let mut s = StrBuf { b: [0; 192], n: 0 };
    for x in [a, b] {
        let k = x.len().min(s.b.len() - s.n);
        s.b[s.n..s.n + k].copy_from_slice(&x.as_bytes()[..k]);
        s.n += k;
    }
    s
}
#[cfg(feature = "htplive")]
struct StrBuf {
    b: [u8; 192],
    n: usize,
}
#[cfg(feature = "htplive")]
impl core::ops::Deref for StrBuf {
    type Target = str;
    fn deref(&self) -> &str {
        core::str::from_utf8(&self.b[..self.n]).unwrap_or("")
    }
}

#[cfg(feature = "htplive")]
/// One exchange between the device and the node through frames: the device's datagrams in, the node's turn, the
/// node's datagrams to the device (and its replies in). Some(message length) when a command's answer came whole.
#[allow(clippy::too_many_arguments)]
fn exchange(
    l: &mut Live,
    dev: &mut hsp_link::device::Device,
    ent: &mut TestEntropy,
    req: &mut [u8],
    ans: &mut [u8],
    rlen: usize,
    now: i64,
    to_node: &dyn Fn(&mut Live, &[u8], i64) -> bool,
    turn_node: &dyn Fn(&mut Live, i64) -> u32,
    from_node: &dyn Fn(&mut dyn FnMut(&[u8])),
) -> Option<usize> {
    use hsp_link::device::OUT_MAX;
    use hsp_link::remote::Event as Got;
    let mut out = [0u8; OUT_MAX];
    for _ in 0..64 {
        match dev.send(now, ent, &req[..rlen], &mut out) {
            Ok(Some(n)) => {
                to_node(l, &out[..n], now);
            }
            Ok(None) => break,
            Err(_) => {}
        }
    }
    turn_node(l, now);
    let mut answer = None;
    // the node's datagrams, copied out first (the device's replies go back in after)
    let mut ds = [[0u8; DMAX]; 8];
    let mut dn = [0usize; 8];
    let mut c = 0;
    from_node(&mut |d| {
        if c < 8 {
            ds[c][..d.len()].copy_from_slice(d);
            dn[c] = d.len();
            c += 1;
        }
    });
    for i in 0..c {
        if let Ok(r) = dev.receive(now, &mut ds[i][..dn[i]], ans, &mut out) {
            if let Got::Answer { message, .. } = r.event {
                answer = Some(message);
            }
            if r.reply_len > 0 {
                to_node(l, &out[..r.reply_len], now);
            }
        }
    }
    if c > 0 {
        turn_node(l, now);
    }
    answer
}
