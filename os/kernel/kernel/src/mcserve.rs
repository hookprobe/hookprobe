// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! `mcserve` — heqk serves Mission Control itself (ADR 0047 D2): the IPS-gated datapath, the
//! SOAR → evidence state, and an HTTP server for the UI + API, in ONE loop on the device. QEMU
//! virt (virtio-net) today; the CM5 GEM path reuses the same pieces (`mcstate`/`http`) behind the
//! existing MetalBridge drain (metal day).
//!
//! Every received frame goes through `packet::verdict` FIRST: a threat is enforced (dropped,
//! counted, SOAR event) and never reaches the TCP stack; only PASS frames addressed to heqk are
//! handed to smoltcp. Every frame smoltcp emits is verdict-gated again on egress. So the
//! operator's own UI connection is inspected by the same detection plane it reports on.
//!
//! Allocation-free: static socket buffers + per-connection fixed scratch (heqk's heap never
//! frees). `CONNS` connection slots on :80; SSE clients hold one each.

use crate::http::{self, Body};
use crate::mcauth::{Auth, Owner};
use crate::mcstate::McState;
use crate::{events, packet};
#[cfg(not(feature = "cm5"))]
use crate::telemetry;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet, SocketStorage};
use smoltcp::phy::{self, ChecksumCapabilities, Device, DeviceCapabilities, Medium};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr, Ipv4Address};

#[cfg(not(feature = "cm5"))]
macro_rules! kprint {
    ($($t:tt)*) => { arch_aarch64::_print(format_args!($($t)*)) };
}

const MTU: usize = 1514;
const TXQ: usize = 32;
// Browsers open ~6 parallel connections per host and each tab holds one SSE stream; smoltcp has
// no listen backlog (a SYN with no free listener is RST), so the pool must cover a real browser
// session. 4 slots reset 5 of 8 parallel requests in the first e2e run.
const CONNS: usize = 16;
const TCP_RX: usize = if cfg!(feature = "visitors") { 8192 } else { 2048 };
const TCP_TX: usize = 16 * 1024;
const SCRATCH: usize = 64 * 1024;
const HTTP_PORT: u16 = 80;
const HTTPS_PORT: u16 = 443; #[cfg(all(feature = "visitors", feature = "mctls", not(feature = "cm5")))] mod doors; /* :443 is open at the doors there, never at Mission Control's own places */ #[cfg(all(feature = "accounts", feature = "mcserve", not(feature = "cm5")))] mod line; const OWN_DOOR: bool = cfg!(not(feature = "visitors"));
/// A plain-HTTP slot that makes no progress for this long is aborted (never an SSE stream).
const STALL_ABORT_MS: i64 = 30_000;
/// A plain-HTTP slot the device closed: aborted when nothing of the response has moved for this long (a client that
/// never sends its own FIN would otherwise hold the slot for good).
const PLAIN_CLOSE_MS: i64 = 10_000;
/// With no plain-HTTP slot listening, the longest-idle one is recycled once it has been idle this long.
const EVICT_IDLE_MS: i64 = 2_000;
/// A held SYN (Ethernet + IPv4 + TCP with options fits; a larger one is not held).
#[cfg(feature = "mctls")]
const SYN_FRAME: usize = 128;
/// SYNs held while every HTTPS slot is taken (more are dropped silently: the client retransmits, never a RST).
#[cfg(feature = "mctls")]
const SYN_Q: usize = 8;
/// A held SYN waits at most this long for a slot (then dropped: the client's own SYN retransmit tries again).
#[cfg(feature = "mctls")]
const SYN_HOLD_MS: i64 = 3000;
/// A slot the device closed keeps its socket until the client acknowledges the response, at most this long.
#[cfg(feature = "mctls")]
const CLOSE_DRAIN_MS: i64 = 2000;
/// TLS connections (ADR 0051): one EL0 TLS-server slot each, on top of the plain-HTTP pool.
#[cfg(feature = "mctls")]
const TLS_N: usize = hal::tlsabi::SLOTS;
#[cfg(not(feature = "mctls"))]
const TLS_N: usize = 0;
/// Every TCP connection slot: plain HTTP `0..CONNS`, HTTPS `CONNS..ALL`.
pub const ALL: usize = CONNS + TLS_N; #[cfg(all(feature = "visitors", feature = "mctls", not(feature = "cm5")))] const MORE: usize = 2 + doors::DOORS + cfg!(feature = "accounts") as usize; #[cfg(not(all(feature = "visitors", feature = "mctls", not(feature = "cm5"))))] const MORE: usize = 2;

#[cfg(not(feature = "cm5"))]
#[inline]
fn cntpct() -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("mrs {}, cntpct_el0", out(reg) v, options(nomem, nostack)) };
    v
}
#[cfg(not(feature = "cm5"))]
#[inline]
fn cntfrq() -> u64 {
    let v: u64;
    unsafe { core::arch::asm!("mrs {}, cntfrq_el0", out(reg) v, options(nomem, nostack)) };
    v
}

/// QEMU virt PL031 RTC data register: seconds since the epoch (QEMU seeds it from the host).
#[cfg(not(feature = "cm5"))]
fn rtc_epoch_secs() -> u64 {
    const PL031_DR: usize = 0x0901_0000;
    unsafe { core::ptr::read_volatile(PL031_DR as *const u32) as u64 }
}

// ---- the smoltcp device: one ingress slot, a multi-slot egress queue, egress verdict-gated ----

struct McDev {
    rx: Option<([u8; MTU], usize)>,
    txq: [([u8; MTU], usize); TXQ],
    txn: usize,
    pub tx_lost: u32,
    pub egress_dropped: u32,
}

impl McDev {
    const fn new() -> Self {
        McDev { rx: None, txq: [([0; MTU], 0); TXQ], txn: 0, tx_lost: 0, egress_dropped: 0 }
    }
}

struct RxTok([u8; MTU], usize);
impl phy::RxToken for RxTok {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0[..self.1])
    }
}

struct TxTok<'a> {
    dev_txq: &'a mut [([u8; MTU], usize); TXQ],
    txn: &'a mut usize,
    lost: &'a mut u32,
    gated: &'a mut u32,
}
impl phy::TxToken for TxTok<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let n = len.min(MTU);
        let mut tmp = [0u8; MTU];
        let r = f(&mut tmp[..n]);
        if packet::verdict(&tmp[..n]).1 != packet::PASS {
            *self.gated += 1; // EGRESS gate: never emit what the rule plane refuses
        } else if *self.txn < TXQ {
            self.dev_txq[*self.txn].0[..n].copy_from_slice(&tmp[..n]);
            self.dev_txq[*self.txn].1 = n;
            *self.txn += 1;
        } else {
            *self.lost += 1; // counted, never silent (TCP retransmits)
        }
        r
    }
}

impl Device for McDev {
    type RxToken<'a> = RxTok;
    type TxToken<'a> = TxTok<'a>;
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.max_transmission_unit = MTU;
        c.medium = Medium::Ethernet;
        // virtio-net here offloads nothing: compute checksums on egress, verify on ingress.
        c.checksum = ChecksumCapabilities::default();
        c
    }
    fn receive(&mut self, _t: Instant) -> Option<(RxTok, TxTok<'_>)> {
        let (f, n) = self.rx.take()?;
        Some((RxTok(f, n), TxTok { dev_txq: &mut self.txq, txn: &mut self.txn, lost: &mut self.tx_lost, gated: &mut self.egress_dropped }))
    }
    fn transmit(&mut self, _t: Instant) -> Option<TxTok<'_>> {
        Some(TxTok { dev_txq: &mut self.txq, txn: &mut self.txn, lost: &mut self.tx_lost, gated: &mut self.egress_dropped })
    }
}

// ---- per-connection HTTP state ----

#[derive(Clone, Copy)]
enum Src {
    Static(&'static [u8]),
    Scratch(usize),
}

#[derive(Clone, Copy)]
enum Conn {
    /// Accumulating the request header block. `since` = when this wait began (0 = not yet started — the
    /// keep-alive idle clock); `served` = requests already answered on this connection.
    Reading { got: usize, since: u64, served: u16 },
    /// Streaming head (in `head`) then body.
    Sending { hlen: usize, hoff: usize, body: Src, boff: usize, keep: bool, carry: usize, served: u16 },
    /// Long-lived SSE stream.
    Sse { last_change: u64, last_ping_ms: u64, session: [u8; 16] },
}

static mut STORAGE: core::mem::MaybeUninit<[SocketStorage<'static>; ALL + MORE]> = core::mem::MaybeUninit::zeroed(); // written empty in `new` (an initialiser here would be stored in the image); // + SNTP + the alert webhook client
// The SNTP client's one UDP socket (the +1 storage slot): two packets of 48 B each way.
static mut NTP_RX_META: [udp::PacketMetadata; 2] = [udp::PacketMetadata::EMPTY; 2];
static mut NTP_RX_BUF: [u8; 128] = [0; 128];
static mut NTP_TX_META: [udp::PacketMetadata; 2] = [udp::PacketMetadata::EMPTY; 2];
static mut NTP_TX_BUF: [u8; 128] = [0; 128];
static mut TCP_RX_BUF: [[u8; TCP_RX]; ALL] = [[0; TCP_RX]; ALL];
static mut TCP_TX_BUF: [[u8; TCP_TX]; ALL] = [[0; TCP_TX]; ALL];
static mut REQ: [[u8; 4096]; ALL] = [[0; 4096]; ALL];
static mut HEAD: [[u8; http::HEAD_MAX]; ALL] = [[0; http::HEAD_MAX]; ALL];
static mut SCRATCH_BUF: [[u8; SCRATCH]; ALL] = [[0; SCRATCH]; ALL];
/// `REQ[i]` holds carried-over (pipelined) bytes the parser has not seen: parse even though nothing new arrived.
static mut CARRIED: [bool; ALL] = [false; ALL];
/// `REQ[i]` holds a whole sign-in request whose key is being stretched (`Auth::before_login`).
static mut SIGNING_IN: [bool; ALL] = [false; ALL];
/// Connection `i` ended: a sign-in it waited for ends with it. `req`: its request buffer.
fn end_sign_in(i: usize, req: &mut [u8]) {
    if core::mem::replace(unsafe { &mut SIGNING_IN[i] }, false) {
        auth().leave(i);
    }
    http::tidy(unsafe { &mut USED[i] }, req, 0);
}
/// Bytes of `REQ[i]` that a request was received into and that were not wiped since.
static mut USED: [usize; ALL] = [0; ALL];
// Owner alert webhook client (operator 2026-11-10): one outbound TCP socket, its buffers and state.
static mut ALERT_RX_BUF: [u8; 512] = [0; 512];
static mut ALERT_TX_BUF: [u8; 1536] = [0; 1536];
static mut ALERT_REQ: [u8; 1400] = [0; 1400];
static mut ALERT_GATE: crate::alerthook::Gate = crate::alerthook::Gate::new();
#[derive(Clone, Copy)]
enum AlertSt {
    Idle,
    Connecting { len: usize, since: i64 },
    Sent { since: i64 },
}
static mut DEV: McDev = McDev::new();
static mut STATE: McState = McState::new();
static mut AUTH: crate::slot::Late<Auth> = crate::slot::Late::new();
impl crate::slot::LateInit for Auth {
    fn late() -> Auth {
        Auth::new(None)
    }
}
static RAND_CTR: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

fn is_for_us(frame: &[u8], mac: [u8; 6]) -> bool {
    frame.len() >= 14 && (frame[..6] == mac || frame[..6] == [0xff; 6])
}

/// The device's Mission Control state (one instance; single-core, owned by the serve loop).
#[allow(static_mut_refs)]
pub fn state() -> &'static mut McState {
    unsafe { &mut STATE }
}

/// Install the owner verifier read from the boot partition (`None` = unclaimed: every protected
/// route refuses — no open claim window).
#[allow(static_mut_refs)]
/// The device has an owner (OWNER.TXT verifier) — the factory station's "unclaimed" state is `false`.
pub fn claimed() -> bool {
    unsafe { (*core::ptr::addr_of!(AUTH)).claimed() }
}

pub fn set_owner(owner: Option<Owner>) {
    auth().replace(owner);
}

#[allow(static_mut_refs)]
fn auth() -> &'static mut Auth {
    unsafe { &mut AUTH }
}

/// 16 bytes for a session id: the hardware TRNG on the CM5 (fail-closed: no TRNG => `None`, the
/// login is refused, the sensor keeps running); QEMU has no TRNG, so a hash of the cycle counter + a counter stands in
/// (QEMU-ONLY — never shipped: the CM5 build takes the TRNG branch).
pub(crate) fn rand16() -> Option<[u8; 16]> {
    #[cfg(feature = "cm5")]
    {
        let a = arch_aarch64::rng200::next_word_strict();
        let b = arch_aarch64::rng200::next_word_strict();
        match (a, b) {
            (Some(a), Some(b)) => {
                let mut o = [0u8; 16];
                o[..8].copy_from_slice(&a.to_le_bytes());
                o[8..].copy_from_slice(&b.to_le_bytes());
                Some(o)
            }
            _ => None, // fail-closed: this login fails, the sensor keeps running
        }
    }
    // QEMU integration-test profile: virtio-rng, fail closed (no login without entropy, as on the CM5)
    #[cfg(all(any(feature = "cloud", feature = "qemu-itest"), not(any(feature = "cm5", feature = "vmgate"))))]
    {
        let a = arch_aarch64::vm_word_strict()?;
        let b = arch_aarch64::vm_word_strict()?;
        let mut o = [0u8; 16];
        o[..8].copy_from_slice(&a.to_le_bytes());
        o[8..].copy_from_slice(&b.to_le_bytes());
        Some(o)
    }
    #[cfg(any(feature = "vmgate", not(any(feature = "cm5", feature = "cloud", feature = "qemu-itest"))))]
    {
        let n = RAND_CTR.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        let mut h = boot_abi::sha256::Hasher::new();
        h.update(&cntpct().to_le_bytes());
        h.update(&n.to_le_bytes());
        h.update(b"heqk-qemu-session");
        let d = h.finish();
        let mut o = [0u8; 16];
        o.copy_from_slice(&d[..16]);
        Some(o)
    }
}

/// How the node gets its IPv4 address.
#[derive(Clone, Copy)]
#[allow(dead_code)] // Static is the QEMU/fixed-address path; the CM5 profile uses Dhcp
pub enum NetMode {
    Static { ip: [u8; 4], prefix: u8, gw: [u8; 4] },
    /// DHCP; until a lease arrives the node keeps the link-local fallback below.
    Dhcp,
}

/// RFC 3927 link-local fallback while DHCP has not answered (operator can still reach the box
/// on a direct cable). The exact host part is derived from the MAC so two devices differ.
const NTP_LOCAL_PORT: u16 = 39_223;
/// The alert connection's source ports. Every port of our own stays below the NAT's outside range: a client's mapping
/// there would take the answers.
const ALERT_PORTS: core::ops::Range<u16> = 32_768..39_000;
const _: () = assert!(NTP_LOCAL_PORT < arch_aarch64::nat::EXT_BASE && ALERT_PORTS.end <= arch_aarch64::nat::EXT_BASE);
const NTP_RETRY_MS: i64 = 16_000;
const NTP_RESYNC_MS: i64 = 3_600_000; const TIME_AT: [[u8; 4]; 2] = [[162, 159, 200, 1], [162, 159, 200, 123]]; // two anycast servers
struct Sntp {
    sock: SocketHandle,
    /// Our outstanding request's transmit timestamp (0 = none outstanding).
    nonce: u64,
    rng: u64,
    server: Option<[u8; 4]>,
    next_ms: i64,
    tries: u32,
    synced_once: bool,
    result: Option<u64>,
}

fn link_local(mac: [u8; 6]) -> [u8; 4] {
    [169, 254, 1 + (mac[4] % 254), 1 + (mac[5] % 254)]
}

/// NIC-agnostic Mission Control node (ADR 0047 D2): smoltcp interface + DHCP + the HTTP
/// connection pool. The caller owns the NIC and the detection plane: it calls `ingress` only for
/// frames that already PASSed `packet::verdict` and that `wants` claims, `service` every loop
/// iteration, and `flush` to put egress frames (verdict-gated in `McDev`) on its NIC.
pub struct McNode {
    iface: Interface,
    sockets: SocketSet<'static>,
    handles: [Option<SocketHandle>; ALL],
    conns: [Conn; ALL],
    /// Plain-HTTP slot `i`: (progress signature, when it last changed in ms).
    plain_seen: [((u64, u32), i64); CONNS],
    /// HTTPS slot `k` (socket `CONNS + k`) has an open session in the EL0 TLS server.
    tls_open: [bool; TLS_N],
    /// HTTPS slot `k` completed its handshake (counted once).
    tls_hs: [bool; TLS_N],
    /// HTTPS slot `k`: [session opened, last activity (ciphertext in / the device's close)] (ms): the slot dump,
    /// the idle slot a held SYN may claim, and how long a closing slot may drain.
    tls_at: [[i64; 2]; TLS_N],
    /// SYNs to :443 that arrived while every HTTPS slot was taken: held (not refused) until a slot listens again.
    #[cfg(feature = "mctls")]
    syn_q: [([u8; SYN_FRAME], usize, i64); SYN_Q],
    dhcp: Option<SocketHandle>,
    mac: [u8; 6],
    pub ip: [u8; 4],
    pub leased: bool,
    gw: Option<[u8; 4]>, #[cfg(feature = "srvgraph")] dhcp_at: Option<[u8; 4]>,
    ntp: Sntp,
    alert_sock: SocketHandle,
    alert: AlertSt,
    /// Detections after this seq are alert candidates (None until the first look: history never alerts).
    alert_cursor: Option<u64>,
    alert_port: u16,
}

static NODE_TAKEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

impl McNode {
    /// Build the node (once per boot: it owns the module's static buffers).
    #[allow(static_mut_refs)]
    #[optimize(size)] pub fn new(mac: [u8; 6], mode: NetMode, seed: u64) -> Option<McNode> {
        if NODE_TAKEN.swap(true, core::sync::atomic::Ordering::SeqCst) {
            return None;
        }
        let dev = unsafe { &mut DEV };
        let mut cfg = Config::new(HardwareAddress::Ethernet(EthernetAddress(mac)));
        cfg.random_seed = seed;
        let mut iface = Interface::new(cfg, dev, Instant::from_millis(0));
        let (ip, prefix, gw) = match mode {
            NetMode::Static { ip, prefix, gw } => (ip, prefix, Some(gw)),
            NetMode::Dhcp => (link_local(mac), 16, None),
        };
        iface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(ip[0], ip[1], ip[2], ip[3]), prefix));
        });
        if let Some(g) = gw {
            let _ = iface.routes_mut().add_default_ipv4_route(Ipv4Address::new(g[0], g[1], g[2], g[3]));
        }
        // SAFETY: core 0, once per node; every element is written before the array is used.
        let storage: &'static mut [SocketStorage<'static>; ALL + MORE] = unsafe {
            let p = core::ptr::addr_of_mut!(STORAGE).cast::<SocketStorage<'static>>();
            for i in 0..ALL + MORE {
                p.add(i).write(SocketStorage::EMPTY);
            }
            &mut *p.cast()
        };
        let mut sockets = SocketSet::new(&mut storage[..]);
        let mut handles: [Option<SocketHandle>; ALL] = [None; ALL];
        // Reserve one slot of the pool for the DHCP socket in DHCP mode.
        let tcp_slots = if matches!(mode, NetMode::Dhcp) { CONNS - 1 } else { CONNS };
        for (i, h) in handles.iter_mut().enumerate().take(tcp_slots) {
            let rx = tcp::SocketBuffer::new(unsafe { &mut TCP_RX_BUF[i][..] });
            let tx = tcp::SocketBuffer::new(unsafe { &mut TCP_TX_BUF[i][..] });
            let mut s = tcp::Socket::new(rx, tx);
            reap_dead_peers(&mut s);
            let _ = s.listen(HTTP_PORT);
            *h = Some(sockets.add(s));
        }
        // HTTPS listeners only when the EL0 TLS server is up with a certificate (ADR 0051).
        #[cfg(feature = "mctls")]
        if crate::tlshost::host().is_some_and(|h| h.ready) {
            for i in CONNS..ALL {
                let rx = tcp::SocketBuffer::new(unsafe { &mut TCP_RX_BUF[i][..] });
                let tx = tcp::SocketBuffer::new(unsafe { &mut TCP_TX_BUF[i][..] });
                let mut s = tcp::Socket::new(rx, tx);
                reap_dead_peers(&mut s);
                if OWN_DOOR { let _ = s.listen(HTTPS_PORT); }
                handles[i] = Some(sockets.add(s));
            }
        }
        let dhcp = match mode {
            NetMode::Dhcp => Some(sockets.add(smoltcp::socket::dhcpv4::Socket::new())),
            NetMode::Static { .. } => None,
        };
        let ntp_sock = {
            let rx = udp::PacketBuffer::new(unsafe { &mut NTP_RX_META[..] }, unsafe { &mut NTP_RX_BUF[..] });
            let tx = udp::PacketBuffer::new(unsafe { &mut NTP_TX_META[..] }, unsafe { &mut NTP_TX_BUF[..] });
            let mut u = udp::Socket::new(rx, tx);
            let _ = u.bind(NTP_LOCAL_PORT);
            sockets.add(u)
        };
        let alert_sock = {
            let rx = tcp::SocketBuffer::new(unsafe { &mut ALERT_RX_BUF[..] });
            let tx = tcp::SocketBuffer::new(unsafe { &mut ALERT_TX_BUF[..] });
            sockets.add(tcp::Socket::new(rx, tx))
        };
        Some(McNode {
            iface, sockets, handles, conns: [Conn::Reading { got: 0, since: 0, served: 0 }; ALL], plain_seen: [((0, 0), 0); CONNS], tls_open: [false; TLS_N], tls_hs: [false; TLS_N], tls_at: [[0; 2]; TLS_N], #[cfg(feature = "mctls")] syn_q: [([0; SYN_FRAME], 0, 0); SYN_Q], dhcp, mac, ip, leased: dhcp.is_none(), gw, #[cfg(feature = "srvgraph")] dhcp_at: None,
            ntp: Sntp { sock: ntp_sock, nonce: 0, rng: seed | 1, server: None, next_ms: 0, tries: 0, synced_once: false, result: None },
            alert_sock, alert: AlertSt::Idle, alert_cursor: None, alert_port: ALERT_PORTS.start + (seed % 6_000) as u16,
        })
    }

    /// Multi-home the node: also answer on `ip/prefix` (G12-M: the management sub-interface). The primary
    /// address is untouched. Returns false when the interface has no room (smoltcp keeps 2 by default) or
    /// the address is already present.
    pub fn add_address(&mut self, ip: [u8; 4], prefix: u8) -> bool {
        let cidr = IpCidr::new(IpAddress::v4(ip[0], ip[1], ip[2], ip[3]), prefix);
        let mut ok = false;
        self.iface.update_ip_addrs(|v| {
            if !v.contains(&cidr) {
                ok = v.push(cidr).is_ok();
            }
        });
        ok
    }

    /// Stop answering on a secondary address (G12-M after a live WAN change moved / removed the management
    /// sub-interface). The primary address cannot be removed here.
    #[cfg_attr(not(feature = "cm5"), allow(dead_code))]
    pub fn remove_address(&mut self, ip: [u8; 4], prefix: u8) {
        let cidr = IpCidr::new(IpAddress::v4(ip[0], ip[1], ip[2], ip[3]), prefix);
        let primary = IpAddress::v4(self.ip[0], self.ip[1], self.ip[2], self.ip[3]);
        self.iface.update_ip_addrs(|v| v.retain(|c| *c != cidr || c.address() == primary));
    }

    /// Does this frame belong to the node (our MAC or broadcast)?
    pub fn wants(&self, frame: &[u8]) -> bool {
        is_for_us(frame, self.mac)
    }

    /// Feed one frame that already PASSed the detection plane.
    #[allow(static_mut_refs)]
    pub fn ingress(&mut self, frame: &[u8], now_ms: i64) {
        #[cfg(feature = "mctls")]
        if self.hold_syn(frame, now_ms) {
            return;
        }
        self.feed(frame, now_ms);
    }

    #[allow(static_mut_refs)]
    fn feed(&mut self, frame: &[u8], now_ms: i64) {
        let dev = unsafe { &mut DEV };
        let n = frame.len().min(MTU);
        let mut b = [0u8; MTU];
        b[..n].copy_from_slice(&frame[..n]);
        dev.rx = Some((b, n));
        self.iface.poll(Instant::from_millis(now_ms), dev, &mut self.sockets);
    }

    /// DHCP progress + every HTTP connection + one stack poll. Returns true when the lease
    /// changed (so the caller can announce the new address).
    #[allow(static_mut_refs)]
    pub fn service(&mut self, st: &McState, now_ms: i64) -> bool {
        let mut changed = false; #[cfg(feature = "actlog")] crate::lastrec::tick(st, now_ms.max(0) as u64); #[cfg(feature = "devnum")] crate::devnums::tick(st, now_ms.max(0) as u64);
        if let Some(dh) = self.dhcp {
            use smoltcp::socket::dhcpv4::Event;
            match self.sockets.get_mut::<smoltcp::socket::dhcpv4::Socket>(dh).poll() {
                Some(Event::Configured(c)) => {
                    let a = c.address.address().octets();
                    self.iface.update_ip_addrs(|v| {
                        v.clear();
                        let _ = v.push(IpCidr::Ipv4(c.address));
                    });
                    if let Some(r) = c.router {
                        let _ = self.iface.routes_mut().add_default_ipv4_route(r);
                    }
                    self.gw = c.router.map(|r| r.octets()); #[cfg(feature = "srvgraph")] { self.dhcp_at = Some(c.server.address.octets()); }
                    self.ntp.next_ms = 0; // a new lease: try time right away
                    self.ip = a;
                    self.leased = true;
                    changed = true;
                }
                Some(Event::Deconfigured) => {
                    let ll = link_local(self.mac);
                    self.iface.update_ip_addrs(|v| {
                        v.clear();
                        let _ = v.push(IpCidr::new(IpAddress::v4(ll[0], ll[1], ll[2], ll[3]), 16));
                    });
                    self.iface.routes_mut().remove_default_ipv4_route();
                    self.gw = None; #[cfg(feature = "srvgraph")] { self.dhcp_at = None; }
                    self.ip = ll;
                    self.leased = false;
                    changed = true;
                }
                None => {}
            }
        }
        auth().stretch_step(now_ms.max(0) as u64);
        for i in 0..CONNS {
            let Some(h) = self.handles[i] else { continue };
            let s = self.sockets.get_mut::<tcp::Socket>(h);
            // A slot in TIME-WAIT has already exchanged FINs; holding it for the 2*MSL timer only starves
            // the listener pool under bursts — recycle it straight to Listen.
            if s.state() == tcp::State::TimeWait {
                s.abort();
            }
            if !s.is_open() {
                let _ = s.listen(HTTP_PORT);
                end_sign_in(i, unsafe { &mut (*core::ptr::addr_of_mut!(REQ))[i] });
                self.conns[i] = Conn::Reading { got: 0, since: 0, served: 0 };
                continue;
            }
            serve_conn(i, &mut Plain(s), &mut self.conns[i], st, now_ms as u64);
            self.plain_reap(i, now_ms);
        }
        self.plain_make_room(now_ms);
        #[cfg(feature = "mctls")]
        {
            for i in CONNS..ALL {
                self.tls_service(i, st, now_ms);
            }
            self.syn_step(now_ms); #[cfg(all(feature = "visitors", feature = "mctls", not(feature = "cm5")))] self.doors_service(st, now_ms);
        }
        if self.leased {
            self.sntp_step(now_ms);
        }
        self.alert_step(st, now_ms); #[cfg(all(feature = "accounts", feature = "mcserve", not(feature = "cm5")))] self.line_step(st, now_ms);
        let dev = unsafe { &mut DEV };
        self.iface.poll(Instant::from_millis(now_ms), dev, &mut self.sockets);
        changed
    }

    /// Slots whose life is bounded by something else: an SSE stream (signed-in only) and a model-chunk body being
    /// streamed (`modelup` has its own stall limit).
    fn plain_exempt(c: Conn) -> bool {
        match c {
            Conn::Sse { .. } => true,
            #[cfg(feature = "modelup")]
            Conn::Reading { since, .. } => since == MSTREAM_MARK,
            _ => false,
        }
    }

    /// Note plain slot `i`'s progress and abort it when it has made none for too long.
    fn plain_reap(&mut self, i: usize, now_ms: i64) {
        let Some(h) = self.handles[i] else { return };
        let s = self.sockets.get_mut::<tcp::Socket>(h);
        let state = s.state();
        let closing = matches!(state, tcp::State::FinWait1 | tcp::State::FinWait2 | tcp::State::Closing | tcp::State::LastAck);
        // after our close only the draining of our own bytes counts: what the client still sends does not
        let queued = s.send_queue() as u32; // at most TCP_TX = 16 KiB, so the state fits above it
        let sig = if closing {
            (u64::MAX, queued)
        } else {
            let at = match self.conns[i] {
                Conn::Reading { got, served, .. } => (served as u64) << 32 | got as u64,
                Conn::Sending { hoff, boff, .. } => 1 << 48 | (hoff + boff) as u64,
                Conn::Sse { .. } => 2 << 48,
            };
            (at, (state as u32) << 16 | queued)
        };
        let (seen, at) = self.plain_seen[i];
        if sig != seen || matches!(state, tcp::State::Listen | tcp::State::Closed) {
            self.plain_seen[i] = (sig, now_ms);
        } else if !Self::plain_exempt(self.conns[i]) && now_ms - at >= if closing { PLAIN_CLOSE_MS } else { STALL_ABORT_MS } {
            s.abort();
        }
    }

    /// No plain-HTTP slot listening (a new client would be reset): recycle the one idle longest, if any has been idle
    /// for `EVICT_IDLE_MS`. A slot already closed is on its way back to Listen, so nothing else is taken then.
    fn plain_make_room(&mut self, now_ms: i64) {
        let mut pick: Option<usize> = None;
        for i in 0..CONNS {
            let Some(h) = self.handles[i] else { continue };
            if matches!(self.sockets.get::<tcp::Socket>(h).state(), tcp::State::Listen | tcp::State::Closed | tcp::State::TimeWait) {
                return;
            }
            if !Self::plain_exempt(self.conns[i]) && now_ms - self.plain_seen[i].1 >= EVICT_IDLE_MS
                && pick.is_none_or(|p| self.plain_seen[i].1 < self.plain_seen[p].1)
            {
                pick = Some(i);
            }
        }
        if let Some(h) = pick.and_then(|i| self.handles[i]) {
            self.sockets.get_mut::<tcp::Socket>(h).abort();
        }
    }

    /// Owner alert webhook: at most one request in flight; the next gated detection when idle.
    fn alert_step(&mut self, st: &McState, now_ms: i64) {
        use crate::alerthook as ah;
        let Some(hook) = ah::get() else {
            self.alert_cursor = None;
            return;
        };
        let s = self.sockets.get_mut::<tcp::Socket>(self.alert_sock);
        match self.alert {
            AlertSt::Idle => {
                let first = self.alert_cursor.is_none(); // first look: history never alerts
                let pick = ah::oldest_unseen(&mut self.alert_cursor, |after, f| st.for_each_det_after(after, &mut |d, _ms| f(d.seq, (d.rule_id, d.src, d.dst, d.dport, d.verdict))));
                if first {
                    return;
                }
                let mut mb = [0u8; 64];
                let n = if let Some((seq, (rule, src, dst, dport, verdict))) = pick {
                    // one detection per step, oldest first: below-threshold and gated-out ones advance the cursor too
                    let info = crate::rulecat::lookup_or_generic(rule);
                    if info.severity > hook.min_sev {
                        return;
                    }
                    let Some(held) = (unsafe { (*core::ptr::addr_of_mut!(ALERT_GATE)).admit(rule, src, now_ms as u64) }) else {
                        unsafe { (*core::ptr::addr_of_mut!(ah::STATS_HELD)) += 1 };
                        return;
                    };
                    let a = ah::Alert { seq, rule_id: crate::rulecat::HEQK_RULE_BAND + rule as u32, msg: info.msg, severity: info.severity, src, dst, dport,
                        action: if verdict == 2 { "dropped" } else { "observed" }, held_back: held };
                    ah::request(&hook, &a, unsafe { &mut *core::ptr::addr_of_mut!(ALERT_REQ) })
                } else {
                    // D-01: no detection is waiting: one notice per new restricted device, through the same storm gate
                    // (once an hour per device, MAX_PER_HOUR in all). Owner policy, not a detection: `action` = its policy.
                    use crate::devpolicy as dp;
                    if dp::NEW_ALERT_SEVERITY > hook.min_sev {
                        return;
                    }
                    let Some((mac, pol)) = dp::take_new_alert() else { return };
                    let Some(held) = (unsafe { (*core::ptr::addr_of_mut!(ALERT_GATE)).admit(dp::NEW_ALERT_RULE, u32::from_be_bytes([mac[2], mac[3], mac[4], mac[5]]), now_ms as u64) }) else {
                        unsafe { (*core::ptr::addr_of_mut!(ah::STATS_HELD)) += 1 };
                        return;
                    };
                    let src = st.lease_table().0.iter().find(|l| l.used && l.mac == mac).map_or(0, |l| u32::from_be_bytes(l.ip));
                    let a = ah::Alert { seq: 0, rule_id: crate::rulecat::HEQK_RULE_BAND + dp::NEW_ALERT_RULE as u32, msg: dp::new_alert_msg(&mac, &mut mb), severity: dp::NEW_ALERT_SEVERITY, src, dst: 0, dport: 0,
                        action: pol.name(), held_back: held };
                    ah::request(&hook, &a, unsafe { &mut *core::ptr::addr_of_mut!(ALERT_REQ) })
                };
                if n == 0 {
                    return;
                }
                s.abort();
                self.alert_port = if self.alert_port + 1 >= ALERT_PORTS.end { ALERT_PORTS.start } else { self.alert_port + 1 };
                let ep = (IpAddress::v4(hook.ip[0], hook.ip[1], hook.ip[2], hook.ip[3]), hook.port);
                if s.connect(self.iface.context(), ep, self.alert_port).is_ok() {
                    unsafe { crate::mcmgmt::OUT_FLOW = Some((hook.ip, hook.port, self.alert_port)) };
                    ah::note_queued();
                    self.alert = AlertSt::Connecting { len: n, since: now_ms };
                } else {
                    ah::note_result(0);
                }
            }
            AlertSt::Connecting { len, since } => {
                if s.may_send() {
                    let req = unsafe { &(&*core::ptr::addr_of!(ALERT_REQ))[..len] };
                    if s.send_slice(req).ok() == Some(len) {
                        self.alert = AlertSt::Sent { since: now_ms };
                    } else {
                        s.abort();
                        ah::note_result(0);
                        self.alert = AlertSt::Idle;
                    unsafe { crate::mcmgmt::OUT_FLOW = None };
                    }
                } else if now_ms - since > 10_000 || !s.is_open() {
                    s.abort();
                    ah::note_result(0);
                    self.alert = AlertSt::Idle;
                    unsafe { crate::mcmgmt::OUT_FLOW = None };
                }
            }
            AlertSt::Sent { since } => {
                let mut head = [0u8; 16];
                let got = if s.can_recv() { s.recv_slice(&mut head).unwrap_or(0) } else { 0 };
                if got >= 12 {
                    ah::note_result(ah::status(&head[..got]));
                    s.abort();
                    self.alert = AlertSt::Idle;
                    unsafe { crate::mcmgmt::OUT_FLOW = None };
                } else if now_ms - since > 10_000 || (!s.is_open() && got == 0) {
                    s.abort();
                    ah::note_result(0);
                    self.alert = AlertSt::Idle;
                    unsafe { crate::mcmgmt::OUT_FLOW = None };
                }
            }
        }
    }

    /// No SNTP from this node (the AP's node lives on the LAN side; its gateway is itself).
    pub fn disable_sntp(&mut self) {
        self.ntp.next_ms = i64::MAX;
    }

    /// A validated wall-clock reading (Unix ms at the moment it was taken), once per reply. The
    /// caller applies it with `McState::sync_clock(ms, cntpct())`.
    pub fn take_time(&mut self) -> Option<u64> {
        self.ntp.result.take()
    }

    /// The SNTP client (RFC 4330): ask the DHCP router first, then the public anycast servers;
    /// accept ONLY a reply from the server asked, from port 123, that echoes our nonce.
    fn sntp_step(&mut self, now_ms: i64) {
        let n = &mut self.ntp;
        let u = self.sockets.get_mut::<udp::Socket>(n.sock);
        let mut buf = [0u8; 64];
        while let Ok((len, meta)) = u.recv_slice(&mut buf) {
            #[allow(unreachable_patterns)]
            let from = match meta.endpoint.addr {
                IpAddress::Ipv4(a) => a.octets(),
                _ => continue,
            };
            let asked = n.server == Some(from);
            if !asked || meta.endpoint.port != 123 || n.nonce == 0 {
                continue;
            }
            if let Some(ms) = crate::mcstate::sntp_parse_strict(&buf[..len], n.nonce) {
                n.result = Some(ms);
                n.nonce = 0; // one answer per request (a replayed copy is refused)
                n.synced_once = true;
                n.tries = 0;
                n.next_ms = now_ms + NTP_RESYNC_MS;
            }
        }
        if now_ms < n.next_ms {
            return;
        }
        // Candidate list: the router this lease named, then two anycast servers.
        let cands: [Option<[u8; 4]>; 3] = [self.gw, Some(TIME_AT[0]), Some(TIME_AT[1])];
        let pick = cands.iter().cycle().skip(n.tries as usize % 3).take(3).flatten().next().copied();
        let Some(srv) = pick else { return };
        n.rng ^= n.rng << 13;
        n.rng ^= n.rng >> 7;
        n.rng ^= n.rng << 17;
        n.nonce = n.rng | 1;
        let mut req = [0u8; 48];
        req[0] = 0x23; // LI 0 | VN 4 | Mode 3 (client)
        req[40..48].copy_from_slice(&n.nonce.to_be_bytes()); // transmit timestamp = our nonce
        let ep = (IpAddress::v4(srv[0], srv[1], srv[2], srv[3]), 123u16);
        if u.send_slice(&req, ep).is_ok() {
            n.server = Some(srv);
        }
        n.tries = n.tries.wrapping_add(1);
        n.next_ms = now_ms + if n.synced_once { NTP_RESYNC_MS } else { NTP_RETRY_MS };
    }

    /// Put queued egress frames on the NIC via `tx` (returns false when the NIC cannot take one
    /// yet — the rest stay queued, in order).
    #[allow(static_mut_refs)]
    pub fn flush(&mut self, mut tx: impl FnMut(&[u8]) -> bool) {
        let dev = unsafe { &mut DEV };
        let mut sent = 0;
        while sent < dev.txn {
            let (ref f, n) = dev.txq[sent];
            if !tx(&f[..n]) {
                break;
            }
            sent += 1;
        }
        if sent > 0 {
            dev.txq.copy_within(sent..dev.txn, 0);
            dev.txn -= sent;
        }
    }

    /// A-03 diagnostics (LAN assessment 2026-11-14: a port scan left Mission Control answering no SYN on the
    /// management address): one character per TCP slot — plain HTTP first, then HTTPS — L listen, S SYN, E
    /// established, W close-wait, F fin-wait, C closing / last-ack, T time-wait, X closed, - no socket; and the
    /// number of addresses the node answers on.
    pub fn slot_states(&self, out: &mut [u8; ALL]) -> usize {
        for (k, o) in out.iter_mut().enumerate() {
            *o = match self.handles[k] {
                None => b'-',
                Some(h) => match self.sockets.get::<tcp::Socket>(h).state() {
                    tcp::State::Listen => b'L',
                    tcp::State::SynReceived | tcp::State::SynSent => b'S',
                    tcp::State::Established => b'E',
                    tcp::State::CloseWait => b'W',
                    tcp::State::FinWait1 | tcp::State::FinWait2 => b'F',
                    tcp::State::Closing | tcp::State::LastAck => b'C',
                    tcp::State::TimeWait => b'T',
                    tcp::State::Closed => b'X',
                },
            };
        }
        self.iface.ip_addrs().len()
    }

    /// (tx_lost, egress_gated) — counted, never silent.
    #[allow(static_mut_refs)]
    pub fn tx_stats(&self) -> (u32, u32) {
        let dev = unsafe { &DEV };
        (dev.tx_lost, dev.egress_dropped)
    }
}

/// Drain the SOAR ring into the device's Mission Control state (the ONE drain point when the
/// node runs; callers that also persist/export feed the same events onward via `each`).
pub fn drain_events(st: &mut McState, mut each: impl FnMut(&events::Event)) {
    let mut evs = [events::Event::EMPTY; 32];
    loop {
        let k = events::drain(&mut evs);
        for e in &evs[..k] {
            st.push_event(e);
            each(e);
        }
        if k < evs.len() {
            break;
        }
    }
}

/// QEMU only: MGMTPK.TXT on the test boot disk = 64 hex digits of a test owner public key (see `run`).
#[cfg(all(not(feature = "cm5"), feature = "hsh"))]
fn qemu_test_owner_pk<D: hal::BlockDev>(dev: &D) -> Option<[u8; 32]> {
    let mut sec = [0u8; 512];
    dev.read_block(0, &mut sec).ok()?;
    let p1 = crate::store::parse_mbr(&sec)[0].start;
    if p1 == 0 {
        return None;
    }
    let (lba, _) = crate::fat::locate_contiguous(dev, p1, b"MGMTPK  TXT")?;
    dev.read_block(lba, &mut sec).ok()?;
    let v = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut pk = [0u8; 32];
    for (i, o) in pk.iter_mut().enumerate() {
        *o = v(sec[2 * i])? << 4 | v(sec[2 * i + 1])?;
    }
    Some(pk)
}

/// QEMU virt: boot straight into the device's Mission Control service. Never returns.
#[cfg(not(feature = "cm5"))]
pub fn run() -> ! {
    let Some(mut nic) = arch_aarch64::virtio_net::VirtioNet::open() else {
        kprint!(" [MC] FAIL — no virtio-net device; cannot serve Mission Control\n");
        loop {
            core::hint::spin_loop();
        }
    };
    // A cloud machine is open to everybody: its random numbers come before anything that uses one, and without them nothing listens.
    #[cfg(all(feature = "cloud", not(feature = "cm5")))]
    let seed = crate::clouddisk::start_numbers();
    // ARM THE RULE PLANE first: until rules::init verifies (+JITs) the corpora, every rule is
    // skipped and packet::verdict passes everything (found by this path's first e2e run).
    let (rv, rj) = crate::rules::init();
    kprint!(" [MC] rule plane armed: {} rules verified, {} JIT-compiled\n", rv, rj);
    let mac = nic.mac();
    let frq = cntfrq().max(1);
    let t0 = cntpct();
    #[cfg(not(all(feature = "cloud", not(feature = "cm5"))))]
    let seed = t0 ^ 0x4D43_5345_5256_4500;
    let st = state();
    st.set_clock(rtc_epoch_secs() * 1000, t0, frq);
    // Owner verifier from the attached boot disk's OWNER.TXT (ADR 0037 D3 (retired 2026-11-12; see in part 0051 / 0054 / 0058 / 0059)); none = unclaimed.
    let owner = arch_aarch64::virtio_blk::VirtioBlk::open().and_then(|d| crate::mcauth::load_owner(&d));
    #[cfg(all(feature = "cloud", not(feature = "cm5")))] let owner = owner.or_else(|| crate::clouddisk::disk().and_then(crate::mcauth::load_owner)); set_owner(owner);
    kprint!(" [MC] owner: {}\n", if owner.is_some() { "CLAIMED (OWNER.TXT verifier loaded) — sign-in required" } else { "UNCLAIMED — every protected route refuses (flash with the owner key)" });
    // R6 = D, QEMU ONLY (this fn is `not(cm5)`): an owner PUBLIC key from the test boot disk (MGMTPK.TXT, 64 hex) stands
    // in for an enrolled K_own — QEMU has no DataVolume to enroll into — so mc-e2e can send real HQMGMT1 envelopes
    // signed by its test key. The CM5 owner key comes only from the sealed anchor (ADR 0058 D3).
    #[cfg(feature = "hsh")]
    if let Some(pk) = arch_aarch64::virtio_blk::VirtioBlk::open().and_then(|d| qemu_test_owner_pk(&d)) {
        crate::anchor::install_owner(Some(pk), 1);
        kprint!(" [MC] QEMU test owner key from MGMTPK.TXT: {:02x}{:02x}{:02x}{:02x}… (envelopes verify against it)\n", pk[0], pk[1], pk[2], pk[3]);
    }
    // ADR 0051: the EL0 TLS server + MCTLS.CRT from the same boot disk (before the node: it decides :443).
    #[cfg(feature = "mctls")]
    { #[cfg(all(feature = "cloud", not(feature = "cm5")))] crate::tlshost::bring_up(crate::clouddisk::disk()); #[cfg(not(all(feature = "cloud", not(feature = "cm5"))))] crate::tlshost::bring_up(arch_aarch64::virtio_blk::VirtioBlk::open().as_ref()); }
    let _ = crate::tlshost::probe_selftest(); // autoheal harness H4b: the functional probe of el0-tlshost
    let _ = crate::lansvc::selftest(); // ADR 0050 D4 step 2 (loads the EL0 LAN-services server)
    let _ = crate::el0srv::selftest(); // ADR 0065 step 2: the resident EL0 driver substrate (el0-wifi + a fake device)
    #[cfg(all(feature = "smpstream-gate", not(feature = "cm5")))]
    let _ = crate::el0srv::stream_selftest(); // M3.5c: el0-wifi as a stream on a worker core (QEMU -smp 2)
    #[cfg(not(feature = "cm5"))]
    let _ = crate::el0srv::regs_selftest(); // the device page is read-only for its server
    let _ = crate::el0srv::split_selftest(); // ADR 0065 step 4g S1: bus server + WPA security server, supervised apart
    let _ = crate::el0srv::keyer::selftest(); // ADR 0065 step 3b: the WPA 4-way in el0-wifi
    let _ = crate::lansvc::excursion_cost(200); // out-of-kernel Wi-Fi driver ADR, step 1 (QEMU: path only, times are not metal)
    #[cfg(feature = "wpa3")]
    let _ = crate::el0srv::sae_selftest(); // ADR 0065 steps 3c/3d: WPA3-SAE + PMKSA in el0-wifi
    #[cfg(feature = "wpa3")]
    let _ = crate::lansvc::sae_selftest(); // ADR 0050 D4 step 5c: the SAE station-frame walk in EL0
    #[cfg(feature = "swifi")]
    let _ = crate::superv::swifi_campaign(); // autoheal harness H6: the fault-injection campaign (never shipped)
    let _ = crate::hsh::selftest(0); // ADR 0059 step 4a: the EL0 management shell + the management ABI
    #[cfg(feature = "mctls")]
    let _ = crate::superv::complain_selftest(); // autoheal harness H4c: the complaint channel (every EL0 server loaded by now)
    #[cfg(all(feature = "hsh", feature = "mctls"))]
    let _ = crate::hsh::probe_selftest(); #[cfg(feature = "srvgraph")] let _ = crate::srvgraph::selftest(); /* D1: the functional probe of el0-hsh */ #[cfg(all(feature = "svcdeps", not(feature = "cm5")))] let _ = crate::svcprobe::selftest(); #[cfg(all(feature = "svcdeps", not(feature = "cm5")))] let _ = crate::svcprobe::live_selftest(); #[cfg(all(feature = "quictap", not(feature = "cm5")))] let _ = crate::quictap::selftest(); #[cfg(all(feature = "graphsrv", not(feature = "cm5")))] let _ = (crate::graphhost::selftest(), crate::graphfeed::selftest()); #[cfg(all(feature = "graphsrv", not(feature = "cm5")))] let _ = crate::graphlabel::selftest(); #[cfg(all(feature = "graphsrv", not(feature = "cm5")))] let _ = crate::graphlabel::keep_selftest(); #[cfg(all(feature = "graphsrv", not(feature = "cm5")))] let _ = (crate::graphfeed::explain_selftest() & crate::graphfeed::forget_selftest() & crate::graphfeed::users_selftest(), crate::graphaccess::selftest()); // + ADR 0089 D3 [P-svcdeps] [P-svcdeps-live], D7 [P-quictap] (bench)
    #[cfg(feature = "neuro")]
    let _ = crate::neuro::selftest(); // HookProbe Neuro N0: el0-neuro hosted (ABI, golden, fault, validation, backpressure)
    #[cfg(feature = "qemu-itest")]
    let _ = crate::itest::selftest(); // QEMU integration-test profile: virtio-rng entropy (or FAIL-CLOSED without it)
    #[cfg(feature = "qemu-itest")]
    let _ = crate::itest::volume_selftest(); // the per-VM sealed volume: VEK under the fw_cfg KEK, identity, at-rest / integrity / wrong-key / rotation
    let _ = crate::el0as::report(); #[cfg(all(feature = "apps", not(any(feature = "appersist", feature = "cm5", feature = "cloud"))))] crate::appsapi::bring_up(); #[cfg(all(feature = "apps", feature = "visitors", not(feature = "cm5")))] crate::cloudapps::bring_up(); #[cfg(all(feature = "accounts", feature = "mcserve", not(feature = "cm5")))] crate::accounts::bring_up(); // ADR 0065 S0: every resident EL0 server loaded by now is in its own address space
    #[cfg(feature = "hsh")]
    let _ = crate::hsh::selftest_web(0); // R6 = D: owner-signed HQMGMT1 envelopes on the web carrier
    let now_ms = || (cntpct().wrapping_sub(t0) / (frq / 1000).max(1)) as i64;
    // DHCP (QEMU's user-mode network serves 10.0.2.15), the production address path.
    let mut node = McNode::new(mac, NetMode::Dhcp, seed).expect("one node per boot");
    kprint!(" [MC] heqk Mission Control up — {} UI assets embedded; every frame IPS-gated both ways; DHCP in progress (fallback {}.{}.{}.{})\n",
        http::UI_ASSETS.len(), node.ip[0], node.ip[1], node.ip[2], node.ip[3]);

    let mut frame = [0u8; MTU];
    let mut last_sample = 0i64;
    let mut last_hb = 0i64;
    // Storage step 5 (bench `storsvc`, QEMU): the storage service's UDP port on this loop's real NIC.
    #[cfg(feature = "storsvc")]
    crate::storsvc::live_init(); #[cfg(feature = "htplive")] crate::htplive::live_init(now_ms(), node.ip);
    // QEMU integration-test profile: the G19 tunnel to the build-time PoP (S1 / E2 evidence)
    #[cfg(feature = "qemu-itest")]
    let mut g19p = crate::itest::G19Probe::start(now_ms());
    loop {
        let now = now_ms(); #[cfg(all(feature = "apps", not(any(feature = "appersist", feature = "cm5", feature = "cloud"))))] crate::appsapi::beat(crate::superv::now_ms()); #[cfg(all(feature = "apps", feature = "visitors", not(feature = "cm5")))] crate::cloudapps::beat(crate::superv::now_ms(), st.clock_synced.then(|| st.epoch_ms(cntpct()) / 1000));
        let mut budget = 64;
        while budget > 0 {
            budget -= 1;
            let Some(n) = nic.rx(&mut frame) else { break };
            #[cfg(feature = "qemu-itest")]
            if let Some(p) = g19p.as_mut() {
                if p.rx(&mut frame, n, now) {
                    continue; // the PoP's handshake / tunnel datagram (consumed by G19)
                }
            }
            st.seen += 1;
            let src = crate::net::eth_ipv4_src(&frame[..n]);
            if src != 0 && crate::behavioral::is_internal(src) {
                let ms = st.epoch_ms(cntpct());
                st.note_host(src, ms);
            }
            if packet::verdict(&frame[..n]).1 != packet::PASS {
                st.dropped += 1;
                continue;
            }
            st.forwarded += 1;
            // after the ingress gate, before the node: a datagram for the storage port is the service's
            #[cfg(feature = "storsvc")]
            if crate::storsvc::on_frame(&frame[..n], &node.ip, 0, now as u64) || crate::storsvc::htplive_frame(&frame[..n], node.ip, now as u64) {
                continue;
            }
            #[cfg(feature = "sensorsvc")] if crate::sensorsvc::on_frame(&frame[..n], &node.ip) { continue; } if node.wants(&frame[..n]) {
                node.ingress(&frame[..n], now);
            }
        }
        #[cfg(feature = "qemu-itest")]
        if let Some(p) = g19p.as_mut() {
            p.tick(now, node.leased, node.ip, mac, &mut |f| nic.tx(f));
        }
        drain_events(st, |_| {});
        if now - last_sample >= 1000 {
            last_sample = now;
            st.sample_qsecbit(cntpct(), telemetry::score_wide());
        }
        if let Some(ms) = node.take_time() {
            match st.sync_clock(ms, cntpct()) {
                Some(step) => kprint!(" [MC] clock synced by SNTP (step {} ms)\n", step),
                None => kprint!(" [MC] SNTP re-sync REFUSED (step > 1 h)\n"),
            }
        }
        #[cfg(all(feature = "cloud", feature = "mctls", not(feature = "cm5")))] { crate::tlshost::vmcert::poll(now as i64); node.https_on(); } if node.service(st, now) {
            kprint!(" [MC] heqk Mission Control serving on http://{}.{}.{}.{}:{} ({})\n",
                node.ip[0], node.ip[1], node.ip[2], node.ip[3], HTTP_PORT, if node.leased { "DHCP lease" } else { "link-local fallback" });
        }
        #[cfg(not(feature = "srvgraph"))] node.flush(|f| nic.tx(f)); #[cfg(feature = "srvgraph")] node.flush_told(|f| nic.tx(f)); #[cfg(feature = "sensorsvc")] crate::sensorsvc::poll(mac, node.ip, [st.seen, st.forwarded, st.dropped].map(|v| v as u64), &mut |f| packet::verdict(f).1 == packet::PASS && nic.tx(f));
        // the storage service's turn; what it sends passes the same egress verdict as every other frame
        #[cfg(feature = "storsvc")]
        if st.epoch_at_ms(0) != 0 {
            // wall time for the service (snapshot locks, schedules): usable by it only once SNTP has set the clock
            crate::storsvc::set_wall(st.epoch_at_ms(now as u64), now as u64, st.clock_synced);
        }
        #[cfg(feature = "storsvc")]
        crate::storsvc::live_poll(now as u64, node.ip, mac, &mut |f| packet::verdict(f).1 == packet::PASS && nic.tx(f)); #[cfg(feature = "htplive")] crate::htplive::poll(now as u64, mac, &mut |f| packet::verdict(f).1 == packet::PASS && nic.tx(f));
        if now - last_hb >= 10_000 {
            last_hb = now;
            let (lost, gated) = node.tx_stats();
            #[cfg(feature = "mctls")]
            node.log_tls_slots(now);
            #[cfg(feature = "mctls")]
            if let Some(h) = crate::tlshost::host() {
                let t = unsafe { TLS_STATS };
                kprint!(" [MC-TLS hb] ready={} calls={} handshakes={} pq_hybrid={} records_out={} failed_closed={} rate_limited={} tls_errors={} timeouts={} faults={} restarts={} syn_held={} idle_closed={}\n",
                    h.ready, h.calls, t[0], t[3], t[1], t[2], t[4], h.tls_errors, h.timeouts, h.faults, h.restarts, t[6], t[5]);
            }
            kprint!(" [MC hb] seen={} passed={} dropped={} detections={} qsecbit_raw={} rules_active={} tx_lost={} egress_gated={}\n",
                st.seen, st.forwarded, st.dropped, st.detections(), telemetry::score(), crate::rules::active_rules(), lost, gated);
        }
    }
}

/// Pre-soak review 2026-11-22: a peer that vanishes without a FIN (a laptop that sleeps with the dashboard's SSE
/// stream open, a phone that leaves Wi-Fi, a LAN host that stops ACKing on purpose) held its Mission Control slot
/// until reboot: smoltcp never gives up retransmitting without a timeout, an ESTABLISHED SSE stream keeps
/// `may_send()`, and a closed plain-HTTP slot sits in FIN-WAIT forever. Eight such peers and HTTPS refused everyone.
/// With a timeout the socket aborts (back to Listen through `!is_open()`) once the peer has been silent that long, in
/// any state; keep-alive probes make an idle-but-alive peer answer, so only a dead one is reaped. Both settings
/// survive `listen()` / `abort()` (smoltcp's reset keeps them), so they are set once per socket.
fn reap_dead_peers(s: &mut tcp::Socket) {
    s.set_timeout(Some(smoltcp::time::Duration::from_secs(PEER_SILENT_S)));
    s.set_keep_alive(Some(smoltcp::time::Duration::from_secs(PEER_PROBE_S)));
}
/// A peer silent this long (no segment, not even an ACK of our SSE ping or keep-alive probe) is gone.
const PEER_SILENT_S: u64 = 60;
/// Keep-alive probe interval on an idle connection (three probes inside the silence window).
const PEER_PROBE_S: u64 = 15;

#[allow(static_mut_refs)]
fn serve_conn<P: Pipe>(i: usize, s: &mut P, c: &mut Conn, st: &McState, now_ms: u64) {
    serve_step(i, s, c, st, now_ms);
    let held = match *c {
        Conn::Reading { got, .. } => got,
        Conn::Sending { carry, .. } => carry,
        Conn::Sse { .. } => 0,
    };
    http::tidy(unsafe { &mut USED[i] }, unsafe { &mut REQ[i] }, held);
}
fn serve_step<P: Pipe>(i: usize, s: &mut P, c: &mut Conn, st: &McState, now_ms: u64) {
    let req = unsafe { &mut REQ[i] };
    let head = unsafe { &mut HEAD[i] };
    let scratch = unsafe { &mut SCRATCH_BUF[i] };
    match *c {
        Conn::Reading { got, since, served } => {
            #[cfg(feature = "modelup")] if model_conn(i, s, c, req, head, got, since, served, now_ms, false) { return; } // Keep-alive idle clock: a connection waiting too long for its next request is closed (HTTPS
            // has only TLS_N slots — idle browsers must not pin them).
            let mut since = if since == 0 { now_ms.max(1) } else { since };
            if unsafe { SIGNING_IN[i] } {
                if got == 0 || s.peer_closed() {
                    // (got == 0: the connection that asked was ended elsewhere, this one is new)
                    end_sign_in(i, req);
                    if got != 0 {
                        s.close();
                        *c = Conn::Reading { got: 0, since: 0, served: 0 };
                        return;
                    }
                } else {
                    if auth().busy_for(i, now_ms) {
                        return;
                    }
                    unsafe { SIGNING_IN[i] = false; CARRIED[i] = true };
                    since = now_ms.max(1); // it waited for us
                }
            }
            if now_ms.saturating_sub(since) > http::KEEPALIVE_SECS * 1000 {
                s.close();
                *c = Conn::Reading { got: 0, since: 0, served: 0 };
                return;
            }
            if !s.may_recv() && got == 0 {
                if s.peer_closed() {
                    s.close(); // the client ended a kept-alive connection
                    *c = Conn::Reading { got: 0, since: 0, served: 0 };
                } else {
                    *c = Conn::Reading { got, since, served };
                }
                return;
            }
            // (A carried-over pipelined request is parsed even when no new bytes arrived.)
            let carried = unsafe { core::mem::replace(&mut CARRIED[i], false) };
            let n = if s.may_recv() { s.recv(&mut req[got..]) } else { 0 };
            let got = got + n;
            unsafe { USED[i] = USED[i].max(got) };
            *c = Conn::Reading { got, since, served };
            #[cfg(feature = "modelup")] if model_conn(i, s, c, req, head, got, since, served, now_ms, true) { return; } // ADR 0050 D4 step 1: the request is parsed in the EL0 server; the in-kernel parser only when that
            // server could not be loaded on this device (reported at boot).
            // Only bytes the parser has not seen: an idle or half-closed connection must not cost a parse (an EL0
            // excursion, on the budget the TLS server shares) on every loop pass.
            if got == 0 || (n == 0 && !carried) {
                if got > 0 && s.peer_closed() {
                    s.close(); // the rest of the request can never arrive
                    *c = Conn::Reading { got: 0, since: 0, served: 0 };
                }
                return;
            }
            let parsed = crate::tlshost::http_parse(&req[..got]).unwrap_or_else(|| http::parse(&req[..got]));
            match parsed {
                Err(http::ParseErr::Incomplete) => {}
                Err(http::ParseErr::Bad) => {
                    let _ = s.send(http::BAD_REQUEST);
                    s.close();
                }
                Ok(r) => {
                    let rule = if s.secure() { http::PlainRule::Serve } else { plain_rule(r.post) };
                    if rule != http::PlainRule::Serve {
                        let n = http::plain_answer(rule, &r, &mut head[..]);
                        let _ = s.send(&head[..n]);
                        s.close();
                        return;
                    }
                    // Trust on first use: the first owner key stays for good (only its holder can replace it), so it
                    // is never taken over a connection others on the LAN can read and replay.
                    if !s.secure() && r.post && r.path == "/api/anchor/enroll" && crate::anchor::owner().is_none() {
                        use core::fmt::Write as _;
                        const WHY: &str = "{\"ok\":false,\"refused\":\"the first owner key is enrolled over HTTPS only: certify this device first (MCTLS.CRT, tools/mctls-provision.py)\"}";
                        let mut w = crate::mcstate::JsonBuf::new(&mut head[..]);
                        let _ = write!(w, "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", WHY.len(), WHY);
                        let n = w.len;
                        let _ = s.send(&head[..n]);
                        s.close();
                        return;
                    }
                    let mut r = r;
                    r.peer = s.peer(); #[cfg(all(feature = "visitors", feature = "mctls", not(feature = "cm5")))] if doors::is_website(r.host) { let _ = s.send(heqk_site::MISDIRECTED); s.close(); return; } #[cfg(feature = "apps")] if r.path.starts_with("/app/") { let (hlen, n) = crate::appsweb::page(&r, hal::appweb::dest(&req[..got]), auth(), now_ms, &mut head[..], &mut scratch[..]); *c = Conn::Sending { hlen, hoff: 0, body: Src::Scratch(n), boff: 0, keep: false, carry: 0, served }; return; }
                    // (a page of another site is refused below, and must not use up the owner's tries)
                    if r.post && r.path == "/api/login" && (r.origin.is_empty() || crate::actionapi::origin_ok(r.origin, r.host))
                        && !http::with_login_key(r.body, |key| auth().before_login(i, r.peer, key, now_ms, rand16)) {
                        unsafe { SIGNING_IN[i] = true };
                        return;
                    }
                    #[cfg(feature = "visitors")] if r.post && r.path == "/api/messages/open" && !crate::messages::open_ready(i, &crate::actionapi::Ctx { session: r.session, origin: r.origin, host: r.host, csrf: r.csrf, now_ms }, r.body, auth()) { unsafe { SIGNING_IN[i] = true }; return; } if r.post && r.path == "/api/owner-key" {
                        let c = crate::actionapi::Ctx { session: r.session, origin: r.origin, host: r.host, csrf: r.csrf, now_ms };
                        if !crate::ownerapi::rotate_ready(i, &c, r.body, auth(), rand16()) {
                            unsafe { SIGNING_IN[i] = true };
                            return;
                        }
                    }
                    let session = auth().session(r.session, now_ms).unwrap_or([0; 16]);
                    let resp = crate::access::serve(&r, st, auth(), now_ms, rand16, &mut scratch[..]);
                    let keep = r.keep_alive && served + 1 < http::KEEPALIVE_MAX && !matches!(resp.body, Body::Sse);
                    let consumed = r.consumed.min(got);
                    let hlen = http::write_head_ka(&resp, &mut head[..], s.secure(), keep);
                    // Bytes after this request are the next (pipelined) one: keep them at the buffer start.
                    req.copy_within(consumed..got, 0);
                    let carry = got - consumed;
                    let served = served + 1;
                    *c = match resp.body {
                        Body::Static(b) | Body::StaticGz(b) => Conn::Sending { hlen, hoff: 0, body: Src::Static(b), boff: 0, keep, carry, served },
                        Body::Scratch(n) => Conn::Sending { hlen, hoff: 0, body: Src::Scratch(n), boff: 0, keep, carry, served },
                        Body::Sse => {
                            let _ = s.send(&head[..hlen]);
                            Conn::Sse { last_change: u64::MAX, last_ping_ms: now_ms, session }
                        }
                    };
                }
            }
        }
        Conn::Sending { hlen, mut hoff, body, mut boff, keep, carry, served } => {
            if hoff < hlen {
                hoff += s.send(&head[hoff..hlen]);
            }
            if hoff >= hlen {
                let src: &[u8] = match body {
                    Src::Static(b) => b,
                    Src::Scratch(n) => &scratch[..n],
                };
                if boff < src.len() {
                    boff += s.send(&src[boff..]);
                }
                if boff >= src.len() {
                    if keep {
                        // Response complete: wait for the next request on the same connection.
                        unsafe { CARRIED[i] = carry > 0 };
                        *c = Conn::Reading { got: carry, since: now_ms.max(1), served };
                        return;
                    }
                    s.close(); // FIN after the queued bytes drain
                }
            }
            *c = Conn::Sending { hlen, hoff, body, boff, keep, carry, served };
        }
        Conn::Sse { last_change, last_ping_ms, session } => {
            // SSE is server→client only: a client FIN means the EventSource is gone. Without the
            // peer_closed() check a closed tab/reload held its slot (CloseWait) until the next 15 s ping
            // drew an RST — HTTPS has only TLS_N slots (mc-e2e "slots not recycled", 2026-11-08).
            // And it ends with its session (signed out, or the owner key was changed).
            if !s.may_send() || s.peer_closed() || !auth().alive(&session, now_ms) {
                s.close();
                return;
            }
            if st.change != last_change && s.room() > 4096 {
                let n = http::sse_update(st, &mut scratch[..8192]);
                if n > 0 && s.send(&scratch[..n]) > 0 {
                    *c = Conn::Sse { last_change: st.change, last_ping_ms: now_ms, session };
                }
            } else if now_ms.saturating_sub(last_ping_ms) >= 15_000 {
                let _ = s.send(http::SSE_PING);
                *c = Conn::Sse { last_change, last_ping_ms: now_ms, session };
            }
        }
    }
}

/// A byte pipe `serve_conn` talks HTTP over: the TCP socket itself (plain HTTP), or the TLS session that
/// encrypts through the EL0 TLS server (ADR 0051) — one HTTP code path for both ports.
trait Pipe {
    fn may_recv(&self) -> bool;
    fn recv(&mut self, buf: &mut [u8]) -> usize;
    /// Accepts a prefix of `d`; returns how many bytes were taken.
    fn send(&mut self, d: &[u8]) -> usize;
    fn may_send(&self) -> bool;
    /// Free send space (plaintext bytes that would currently be accepted).
    fn room(&self) -> usize;
    fn close(&mut self);
    /// The pipe is TLS (cookies get `Secure`; no https redirect).
    fn secure(&self) -> bool {
        false
    }
    /// The client closed its sending side (FIN) — a kept-alive connection can be released now.
    fn peer_closed(&self) -> bool {
        false
    }
    /// The client's IPv4 address (0.0.0.0 if not known).
    fn peer(&self) -> [u8; 4] {
        [0; 4]
    }
}

fn peer_v4(s: &tcp::Socket) -> [u8; 4] {
    match s.remote_endpoint().map(|e| e.addr) {
        Some(IpAddress::Ipv4(a)) => a.octets(),
        _ => [0; 4],
    }
}

/// HTTPS is up (a certificate is installed): plain :80 then redirects a page load and refuses the rest (ADR 0051 D4).
fn https_ready() -> bool {
    #[cfg(feature = "mctls")]
    {
        crate::tlshost::host().is_some_and(|h| h.ready)
    }
    #[cfg(not(feature = "mctls"))]
    {
        false
    }
}

/// What plain :80 does with a request (`http::plain_rule`).
fn plain_rule(post: bool) -> http::PlainRule {
    #[cfg(feature = "mctls")]
    let given = crate::tlshost::provisioned();
    #[cfg(not(feature = "mctls"))]
    let given = false;
    http::plain_rule(https_ready(), given, post, cfg!(feature = "plainmc"))
}

struct Plain<'a, 'b>(&'a mut tcp::Socket<'b>);
impl Pipe for Plain<'_, '_> {
    fn may_recv(&self) -> bool {
        self.0.may_recv()
    }
    fn recv(&mut self, buf: &mut [u8]) -> usize {
        self.0.recv_slice(buf).unwrap_or(0)
    }
    fn send(&mut self, d: &[u8]) -> usize {
        self.0.send_slice(d).unwrap_or(0)
    }
    fn may_send(&self) -> bool {
        self.0.may_send()
    }
    fn room(&self) -> usize {
        self.0.send_capacity() - self.0.send_queue()
    }
    fn close(&mut self) {
        self.0.close()
    }
    fn peer_closed(&self) -> bool {
        // FIN received (a LISTENING socket also has !may_recv — it must never be closed here).
        self.0.state() == tcp::State::CloseWait
    }
    fn peer(&self) -> [u8; 4] {
        peer_v4(self.0)
    }
}

#[cfg(feature = "mctls")]
mod tls_side {
    use super::*;
    use crate::tlshost::{host, TlsHost};
    use hal::tlsabi::*;

    /// Decrypted request bytes waiting for `serve_conn`, per HTTPS slot.
    pub(super) static mut RX: [[u8; 4096]; TLS_N] = [[0; 4096]; TLS_N];
    pub(super) static mut RXN: [usize; TLS_N] = [0; TLS_N];
    /// Ciphertext staging between the EL0 server's IO region and the socket.
    pub(super) static mut CT: [u8; OUT_TLS_MAX] = [0; OUT_TLS_MAX];
    /// TLS-side counters for the heartbeat: [handshakes, records out, sessions failed closed, of the
    /// handshakes: hybrid post-quantum X25519MLKEM768].
    pub static mut STATS: [u32; 7] = [0; 7]; // [4] = new sessions refused by the handshake rate limit, [5] = idle sessions closed for a held SYN, [6] = SYNs held

    /// Handshake rate limit (ADR 0051): every handshake costs an ECDSA signature + ML-KEM work and is a
    /// timing sample of the signing key; a browser with keep-alive needs a handful. Two token buckets: one for all
    /// clients (BURST sessions, refilled at RATE per second) and one per source address, smaller, so one peer
    /// cannot empty the common one. Either bucket empty refuses the new session.
    pub(super) const HS_BURST: u32 = 32;
    pub(super) const HS_RATE: u32 = 16;
    const HS_SRC_BURST: u32 = 24;
    const HS_SRC_RATE: u32 = 10;
    const HS_SRCS: usize = 16;

    // begin handshake gate (pure; the host proof test cuts this block out)
    #[derive(Clone, Copy)]
    struct Bucket {
        tokens: u32,
        last_ms: i64,
    }

    impl Bucket {
        fn refill(&mut self, now_ms: i64, rate: u32, burst: u32) {
            let dt = now_ms.saturating_sub(self.last_ms).max(0) as u64;
            let add = dt.saturating_mul(rate as u64) / 1000;
            if add > 0 {
                self.tokens = add.saturating_add(self.tokens as u64).min(burst as u64) as u32;
                self.last_ms = now_ms;
            }
        }
    }

    pub(super) struct HsGate {
        all: Bucket,
        /// (source address, its bucket, last time it asked; -1 = unused slot)
        src: [([u8; 4], Bucket, i64); HS_SRCS],
    }

    impl HsGate {
        pub(super) const fn new() -> Self {
            HsGate { all: Bucket { tokens: HS_BURST, last_ms: 0 }, src: [([0; 4], Bucket { tokens: 0, last_ms: 0 }, -1); HS_SRCS] }
        }

        pub(super) fn take(&mut self, peer: [u8; 4], now_ms: i64) -> bool {
            // this source's slot, else the one that asked longest ago (unused slots first) with a full bucket
            let i = match self.src.iter().position(|e| e.2 >= 0 && e.0 == peer) {
                Some(i) => i,
                None => {
                    let i = (0..HS_SRCS).min_by_key(|&k| self.src[k].2).unwrap_or(0);
                    self.src[i] = (peer, Bucket { tokens: HS_SRC_BURST, last_ms: now_ms }, now_ms);
                    i
                }
            };
            let e = &mut self.src[i];
            e.2 = now_ms.max(0);
            e.1.refill(now_ms, HS_SRC_RATE, HS_SRC_BURST);
            self.all.refill(now_ms, HS_RATE, HS_BURST);
            if e.1.tokens == 0 || self.all.tokens == 0 {
                return false;
            }
            e.1.tokens -= 1;
            self.all.tokens -= 1;
            true
        }
    }
    // end handshake gate

    static mut HS_GATE: HsGate = HsGate::new();

    #[allow(static_mut_refs)]
    pub(super) fn hs_take(peer: [u8; 4], now_ms: i64) -> bool {
        unsafe {
            let ok = HS_GATE.take(peer, now_ms);
            if !ok {
                STATS[4] += 1;
            }
            ok
        }
    }

    /// Copy the server's OUT_TLS bytes onto the socket. False if the socket could not take all of them
    /// (a partial TLS record on the wire would corrupt the stream — the caller aborts instead).
    #[allow(static_mut_refs)]
    pub(super) fn flush_tls(h: &TlsHost, s: &mut tcp::Socket, n: usize) -> bool {
        if n == 0 {
            return true;
        }
        let ct = unsafe { &mut CT };
        h.read(OUT_TLS_OFF, &mut ct[..n]);
        s.send_slice(&ct[..n]) == Ok(n)
    }

    pub(super) struct TlsPipe<'a, 'b> {
        pub s: &'a mut tcp::Socket<'b>,
        pub slot: usize,
        pub secs: u64,
        pub open: &'a mut bool,
    }

    #[allow(static_mut_refs)]
    impl Pipe for TlsPipe<'_, '_> {
        fn may_recv(&self) -> bool {
            unsafe { RXN[self.slot] > 0 }
        }
        fn recv(&mut self, buf: &mut [u8]) -> usize {
            let (rx, n) = unsafe { (&mut RX[self.slot], &mut RXN[self.slot]) };
            let k = buf.len().min(*n);
            buf[..k].copy_from_slice(&rx[..k]);
            rx.copy_within(k..*n, 0);
            *n -= k;
            k
        }
        fn send(&mut self, d: &[u8]) -> usize {
            let Some(h) = host() else { return 0 };
            if !*self.open || !self.s.may_send() {
                return 0;
            }
            // Leave room for the record header + tag (+ inner type); one record per call.
            let room = (self.s.send_capacity() - self.s.send_queue()).saturating_sub(64);
            let chunk = d.len().min(SEND_CHUNK).min(room);
            if chunk == 0 {
                return 0;
            }
            let r = h.call(CMD_SEND, self.slot, &d[..chunk], self.secs);
            if r.status != ST_OK || !flush_tls(h, self.s, r.tls_len) {
                unsafe { STATS[2] += 1 };
                *self.open = false;
                self.s.abort();
                return 0;
            }
            unsafe { STATS[1] += 1 };
            chunk
        }
        fn may_send(&self) -> bool {
            *self.open && self.s.may_send()
        }
        fn secure(&self) -> bool {
            true
        }
        fn peer(&self) -> [u8; 4] {
            peer_v4(self.s)
        }
        fn room(&self) -> usize {
            (self.s.send_capacity() - self.s.send_queue()).saturating_sub(64)
        }
        /// FIN received AND every decrypted byte consumed — same contract as the plain-TCP pipe, so
        /// kept-alive / SSE connections over TLS are released on client close, not by a timer.
        fn peer_closed(&self) -> bool {
            self.s.state() == tcp::State::CloseWait && unsafe { RXN[self.slot] } == 0
        }
        fn close(&mut self) {
            if *self.open {
                if let Some(h) = host() {
                    let r = h.call(CMD_CLOSE, self.slot, &[], self.secs);
                    let _ = flush_tls(h, self.s, r.tls_len); // close_notify, best effort
                }
                *self.open = false;
            }
            self.s.close();
        }
    }
}

#[cfg(feature = "mctls")]
pub use tls_side::STATS as TLS_STATS;

#[cfg(feature = "mctls")]
impl McNode {
    /// Diagnostics (heartbeat): one letter per HTTPS slot — L listen, S syn-recv, E established, W close-wait,
    /// F fin-wait, C closing/last-ack, T time-wait, X closed, - none; '*' = TLS session open — then, for every
    /// slot not listening: HTTP state (R reading / S sending / V SSE), session age, ms since the last ciphertext
    /// in, decrypted bytes waiting, TCP send / receive queues.
    #[cfg(not(feature = "cm5"))]
    fn log_tls_slots(&mut self, now: i64) {
        let mut ss = [b' '; TLS_N * 2];
        for k in 0..TLS_N {
            let Some(h) = self.handles[CONNS + k] else { ss[k * 2] = b'-'; continue };
            ss[k * 2] = match self.sockets.get::<tcp::Socket>(h).state() {
                tcp::State::Listen => b'L',
                tcp::State::SynReceived | tcp::State::SynSent => b'S',
                tcp::State::Established => b'E',
                tcp::State::CloseWait => b'W',
                tcp::State::FinWait1 | tcp::State::FinWait2 => b'F',
                tcp::State::Closing | tcp::State::LastAck => b'C',
                tcp::State::TimeWait => b'T',
                tcp::State::Closed => b'X',
            };
            if self.tls_open[k] {
                ss[k * 2 + 1] = b'*';
            }
        }
        kprint!(" [MC-TLS slots] {}t={}s\n", core::str::from_utf8(&ss).unwrap_or("?"), now / 1000);
        for k in 0..TLS_N {
            let Some(h) = self.handles[CONNS + k] else { continue };
            let s = self.sockets.get::<tcp::Socket>(h);
            if ss[k * 2] == b'L' {
                continue;
            }
            let c = match self.conns[CONNS + k] { Conn::Reading { got, .. } => (b'R', got), Conn::Sending { boff, .. } => (b'S', boff), Conn::Sse { .. } => (b'V', 0) };
            let [o, l] = self.tls_at[k];
            kprint!(" [MC-TLS slot {}] {}{} hs={} http={}{} age={}ms idle={}ms rxn={} sq={} rq={}\n", k, ss[k * 2] as char, ss[k * 2 + 1] as char, self.tls_hs[k] as u8, c.0 as char, c.1,
                now - o, now - l, unsafe { tls_side::RXN[k] }, s.send_queue(), s.recv_queue());
        }
    }

    /// One HTTPS slot per iteration: accept → OPEN; ciphertext → RECV (handshake / app data out, plaintext
    /// staged); then the same `serve_conn` as plain HTTP over the TLS pipe. Any TLS failure aborts that
    /// connection only (ADR 0050 D5).
    #[allow(static_mut_refs)]
    fn tls_service(&mut self, i: usize, st: &McState, now_ms: i64) {
        use crate::tlshost::host;
        use hal::tlsabi::*;
        use tls_side::*;
        let Some(h) = self.handles[i] else { return };
        let k = i - CONNS;
        let secs = st.epoch_at_ms(now_ms as u64) / 1000;
        let s = self.sockets.get_mut::<tcp::Socket>(h);
        let Some(th) = host() else { return };
        if s.state() == tcp::State::TimeWait {
            s.abort(); // recycle (see the plain-HTTP loop)
        }
        // The client went away (FIN) before / between requests: release the TLS session and the slot now
        // instead of waiting for the idle clock — a burst of abandoned connections must not pin all slots.
        // A connection that never got a TLS session and is already past Established (the client gave up —
        // its FIN arrived with or before the ClientHello) can never be served: drop it now, unread data and
        // all (metal/QEMU flood 2026-11-07: all 8 slots pinned in CloseWait this way).
        // The device's OWN close (FIN-WAIT-1 / CLOSING / LAST-ACK) with response bytes still unacknowledged is
        // different: TCP delivers (and retransmits) them for up to CLOSE_DRAIN_MS — aborting it at once dropped the
        // tail of a response with its close_notify + FIN, and no RST either (the slot listens again before a poll).
        let state = s.state();
        if !self.tls_open[k]
            && !matches!(state, tcp::State::Listen | tcp::State::SynReceived | tcp::State::Established | tcp::State::Closed)
            && !(matches!(state, tcp::State::FinWait1 | tcp::State::Closing | tcp::State::LastAck)
                && s.send_queue() > 0
                && now_ms - self.tls_at[k][1] < CLOSE_DRAIN_MS)
        {
            s.abort();
        }
        // With a session open: answer whatever the client sent before its FIN, then release (close_notify + FIN).
        if self.tls_open[k] && s.state() == tcp::State::CloseWait && !s.can_recv() && unsafe { RXN[k] } == 0
            && matches!(self.conns[i], Conn::Reading { got: 0, .. })
        {
            let r = th.call(CMD_CLOSE, k, &[], secs);
            let _ = flush_tls(th, s, r.tls_len);
            self.tls_open[k] = false;
            self.tls_at[k][1] = now_ms;
            s.close();
        }
        if !s.is_open() {
            if self.tls_open[k] {
                let _ = th.call(CMD_CLOSE, k, &[], secs);
                self.tls_open[k] = false;
            }
            unsafe { RXN[k] = 0 };
            if OWN_DOOR { let _ = s.listen(HTTPS_PORT); }
            end_sign_in(i, unsafe { &mut (*core::ptr::addr_of_mut!(REQ))[i] });
            self.conns[i] = Conn::Reading { got: 0, since: 0, served: 0 };
            return;
        }
        if !self.tls_open[k] {
            end_sign_in(i, unsafe { &mut (*core::ptr::addr_of_mut!(REQ))[i] });
            if s.state() != tcp::State::Established {
                return;
            }
            if !hs_take(peer_v4(s), now_ms) || th.call(CMD_OPEN, k, &[], secs).status != ST_OK {
                s.abort();
                return;
            }
            self.tls_open[k] = true;
            self.tls_hs[k] = false;
            self.tls_at[k] = [now_ms; 2];
            unsafe { RXN[k] = 0 };
        }
        // Ciphertext in.
        let mut ct = [0u8; 2048];
        while s.can_recv() && self.tls_open[k] {
            let n = s.recv_slice(&mut ct).unwrap_or(0);
            if n == 0 {
                break;
            }
            self.tls_at[k][1] = now_ms;
            let r = th.call(CMD_RECV, k, &ct[..n], secs);
            if r.status != ST_OK || !flush_tls(th, s, r.tls_len) {
                unsafe { STATS[2] += 1 };
                self.tls_open[k] = false;
                s.abort();
                return;
            }
            if r.flags & F_HANDSHAKE_DONE != 0 && !self.tls_hs[k] {
                self.tls_hs[k] = true; // counted once per session
                unsafe { STATS[0] += 1 };
                if r.flags & F_PQ != 0 {
                    unsafe { STATS[3] += 1 };
                }
            }
            if r.plain_len > 0 {
                let (rx, rn) = unsafe { (&mut RX[k], &mut RXN[k]) };
                if *rn + r.plain_len > rx.len() {
                    self.tls_open[k] = false;
                    s.abort();
                    return;
                }
                th.read(OUT_PLAIN_OFF, &mut rx[*rn..*rn + r.plain_len]);
                *rn += r.plain_len;
            }
            if r.flags & (F_CLOSED | F_PEER_CLOSED) != 0 {
                if r.flags & F_CLOSED == 0 {
                    // the client's close_notify: answer with ours (RFC 8446 6.1) before the FIN
                    let r = th.call(CMD_CLOSE, k, &[], secs);
                    let _ = flush_tls(th, s, r.tls_len);
                }
                self.tls_open[k] = false;
                self.tls_at[k][1] = now_ms;
                s.close();
                return;
            }
        }
        let mut open = self.tls_open[k];
        let mut p = TlsPipe { s, slot: k, secs, open: &mut open };
        serve_conn(i, &mut p, &mut self.conns[i], st, now_ms as u64);
        if self.tls_open[k] && !open {
            self.tls_at[k][1] = now_ms; // the device closed it (keep-alive idle / Connection: close): drain clock
        }
        self.tls_open[k] = open;
    }

    /// Is any HTTPS slot listening (free for a new connection)?
    fn tls_listening(&self) -> bool { #[cfg(all(feature = "visitors", feature = "mctls", not(feature = "cm5")))] return self.door_open(); #[cfg(not(all(feature = "visitors", feature = "mctls", not(feature = "cm5"))))]
        self.handles[CONNS..].iter().flatten().any(|h| self.sockets.get::<tcp::Socket>(*h).state() == tcp::State::Listen)
    }

    /// A SYN to :443 while no HTTPS slot listens is HELD, never refused. smoltcp has no accept backlog: the
    /// SYN drew a RST, which a browser takes as a hard failure of that request — CI g3 2026-11-12: right after
    /// Home -> Detect (Home's cancelled connections still draining, Chromium's new ones opening) a module script
    /// got ERR_CONNECTION_RESET and the Detect page never made its API calls. Like a full Linux accept queue:
    /// `syn_step` hands the SYN to the first slot listening again (closing an idle keep-alive slot for it if
    /// needed); one held past SYN_HOLD_MS is dropped silently and the client's own SYN retransmit tries again.
    fn hold_syn(&mut self, f: &[u8], now_ms: i64) -> bool {
        let t = 14 + ((f.get(14).copied().unwrap_or(0) & 15) as usize) * 4;
        if f.len() < t + 20 || f[12..14] != [8, 0] || f[23] != 6 || f[t + 2..t + 4] != HTTPS_PORT.to_be_bytes() || f[t + 13] & 0x16 != 0x02
            || self.handles[CONNS].is_none() || self.tls_listening()
        {
            return false; // not a bare SYN to :443, HTTPS off (refused as before), or a slot is free: smoltcp as usual
        }
        let src = |g: &[u8]| {
            let t = 14 + ((g[14] & 15) as usize) * 4;
            (u32::from_be_bytes([g[26], g[27], g[28], g[29]]), [g[t], g[t + 1]])
        };
        if self.syn_q.iter().any(|(g, n, _)| *n > 0 && src(g) == src(f)) {
            return true; // the client's retransmit of a SYN already held
        }
        if f.len() <= SYN_FRAME {
            if let Some(q) = self.syn_q.iter_mut().find(|q| q.1 == 0) {
                q.0[..f.len()].copy_from_slice(f);
                (q.1, q.2) = (f.len(), now_ms);
                unsafe { tls_side::STATS[6] += 1 };
            }
        }
        true // held, or (queue full / oversized) dropped: never a RST for want of a slot
    }

    /// Held SYNs: expire, hand to listening slots (oldest first), and if one still waits, free a slot for it —
    /// the least recently active idle keep-alive session (handshake done, no request, nothing queued either way,
    /// idle >= 1 s so a just-connected socket is never taken from under its first request) gets close_notify +
    /// FIN, which a browser treats like any idle keep-alive close. At most one such close is in flight.
    #[allow(static_mut_refs)]
    fn syn_step(&mut self, now_ms: i64) {
        loop {
            let mut oldest: Option<usize> = None;
            for q in 0..SYN_Q {
                if self.syn_q[q].1 > 0 && now_ms - self.syn_q[q].2 > SYN_HOLD_MS {
                    self.syn_q[q].1 = 0;
                }
                if self.syn_q[q].1 > 0 && oldest.is_none_or(|o| self.syn_q[q].2 < self.syn_q[o].2) {
                    oldest = Some(q);
                }
            }
            let Some(q) = oldest else { return };
            if !self.tls_listening() {
                break;
            }
            let (f, n) = (self.syn_q[q].0, self.syn_q[q].1);
            self.syn_q[q].1 = 0;
            self.feed(&f[..n], now_ms);
        }
        let mut pick: Option<usize> = None; #[cfg(all(feature = "visitors", feature = "mctls", not(feature = "cm5")))] if !OWN_DOOR { return; } // who waits for a place there waits at a door
        for k in 0..TLS_N {
            let Some(h) = self.handles[CONNS + k] else { continue };
            let s = self.sockets.get::<tcp::Socket>(h);
            if !matches!(s.state(), tcp::State::Established) {
                if s.state() != tcp::State::SynReceived {
                    return; // a slot is already on its way back to Listen
                }
                continue;
            }
            if self.tls_open[k] && self.tls_hs[k] && matches!(self.conns[CONNS + k], Conn::Reading { got: 0, .. })
                && unsafe { tls_side::RXN[k] } == 0 && s.send_queue() == 0 && s.recv_queue() == 0
                && now_ms - self.tls_at[k][1] >= 1000
                && pick.is_none_or(|p| self.tls_at[k][1] < self.tls_at[p][1])
            {
                pick = Some(k);
            }
        }
        let (Some(k), Some(th)) = (pick, crate::tlshost::host()) else { return };
        let s = self.sockets.get_mut::<tcp::Socket>(self.handles[CONNS + k].unwrap());
        let r = th.call(hal::tlsabi::CMD_CLOSE, k, &[], 0);
        let _ = tls_side::flush_tls(th, s, r.tls_len);
        s.close();
        self.tls_open[k] = false;
        self.tls_at[k][1] = now_ms;
        unsafe { tls_side::STATS[5] += 1 };
    }
}

// ---- P4 phase 2 (bench `modelup`): POST /api/upload/model-chunk, streamed ----
// The request never reaches the generic parser (its 1 KiB / 2 KiB body caps stay for every other route): the header
// block is parsed by hal::modelsig::chunk_head (Content-Length 1..=64 KiB, this path only) and the whole auth chain
// runs in modelup::on_head BEFORE any body byte is consumed; then the body is handed to modelup::stream as it arrives
// in this connection's 4 KiB REQ buffer. A connection in the middle of a body is marked by `since == MSTREAM_MARK`;
// any slot reset clears the mark, and the chunk is then abandoned.

#[cfg(feature = "modelup")]
const MSTREAM_MARK: u64 = u64::MAX;
/// Per connection: (the chunk token being streamed, 0 = none; keep-alive after it).
#[cfg(feature = "modelup")]
static mut MSTREAM: [(u32, bool); ALL] = [(0, false); ALL];
/// Per connection: modelup::clock_ms() of the last body byte (review 2026-12-02: a stream with no byte for
/// modelup::STALL_MS is closed here too, so a silent peer cannot keep holding an HTTPS slot after modelup aborted).
#[cfg(feature = "modelup")]
static mut MSTREAM_AT: [u64; ALL] = [0; ALL];

/// True = this connection was handled here. `fresh` = called right after a receive with no stream open (a new request
/// may start); otherwise at the top of the Reading state (a stream may be open).
#[cfg(feature = "modelup")]
#[allow(clippy::too_many_arguments)]
fn model_conn<P: Pipe>(i: usize, s: &mut P, c: &mut Conn, req: &mut [u8; 4096], head: &mut [u8; http::HEAD_MAX], got: usize, since: u64, served: u16, now_ms: u64, fresh: bool) -> bool {
    let ms = unsafe { &mut *core::ptr::addr_of_mut!(MSTREAM[i]) };
    let now = crate::modelup::clock_ms();
    if !fresh {
        if ms.0 == 0 {
            return false;
        }
        if since != MSTREAM_MARK {
            crate::modelup::chunk_abort(ms.0); // the slot was reset under the stream
            *ms = (0, false);
            return false;
        }
        if !s.may_recv() {
            if s.peer_closed() || !s.may_send() {
                crate::modelup::chunk_abort(ms.0);
                *ms = (0, false);
                s.close();
                *c = Conn::Reading { got: 0, since: 0, served: 0 };
            }
            return true;
        }
        let n = s.recv(&mut req[got..]);
        let at = unsafe { &mut *core::ptr::addr_of_mut!(MSTREAM_AT[i]) };
        if n > 0 {
            *at = now;
        } else if now.saturating_sub(*at) > crate::modelup::STALL_MS {
            crate::modelup::chunk_abort(ms.0);
            *ms = (0, false);
            s.close();
            *c = Conn::Reading { got: 0, since: 0, served: 0 };
            return true;
        }
        return model_feed(s, c, ms, &req[..got + n], head, served, now);
    }
    if ms.0 != 0 || matches!(hal::modelsig::chunk_head(&req[..got], crate::mcauth::COOKIE), hal::modelsig::Head::Other) {
        return false;
    }
    if !s.secure() && plain_rule(true) != http::PlainRule::Serve {
        model_reply(s, c, head, 400, "use https", served, false);
        return true;
    }
    match crate::modelup::on_head(&req[..got], auth(), now_ms) {
        crate::modelup::HeadAction::Other => false,
        crate::modelup::HeadAction::Wait => true,
        crate::modelup::HeadAction::Refuse(st, why) => {
            model_reply(s, c, head, st, why, served, false); // nothing of the body was read
            true
        }
        crate::modelup::HeadAction::Stream { token, head_len, keep, .. } => {
            *ms = (token, keep);
            unsafe { MSTREAM_AT[i] = now };
            req.copy_within(head_len..got, 0);
            model_feed(s, c, ms, &req[..got - head_len], head, served, now)
        }
    }
}

/// Body bytes `body` (all of this connection's received bytes) to the open chunk.
#[cfg(feature = "modelup")]
fn model_feed<P: Pipe>(s: &mut P, c: &mut Conn, ms: &mut (u32, bool), body: &[u8], head: &mut [u8; http::HEAD_MAX], served: u16, now: u64) -> bool {
    if body.is_empty() {
        *c = Conn::Reading { got: 0, since: MSTREAM_MARK, served };
        return true;
    }
    match crate::modelup::stream(ms.0, body, now) {
        Ok(false) => *c = Conn::Reading { got: 0, since: MSTREAM_MARK, served },
        Ok(true) => {
            let keep = ms.1;
            *ms = (0, false);
            model_reply(s, c, head, 200, "", served, keep);
        }
        Err(why) => {
            *ms = (0, false);
            model_reply(s, c, head, 400, why, served, false);
        }
    }
    true
}

/// A JSON reply in `head` (status 200: `{"ok":true,"received":N}`; else `{"ok":false,"refused":why}`), sent by the
/// existing Sending state; `keep` = false closes after it.
#[cfg(feature = "modelup")]
fn model_reply<P: Pipe>(_s: &mut P, c: &mut Conn, head: &mut [u8; http::HEAD_MAX], st: u16, why: &str, served: u16, keep: bool) {
    use core::fmt::Write;
    let mut body = [0u8; 256];
    let bl = {
        let mut w = crate::mcstate::JsonBuf::new(&mut body);
        if st == 200 {
            let _ = write!(w, "{{\"ok\":true,\"received\":{}}}", crate::modelup::received());
        } else {
            w.raw("{\"ok\":false,\"refused\":");
            w.string(why);
            w.raw("}");
        }
        w.len
    };
    let reason = match st {
        200 => "OK",
        401 => "Unauthorized",
        403 => "Forbidden",
        409 => "Conflict",
        _ => "Bad Request",
    };
    let hlen = {
        let mut w = crate::mcstate::JsonBuf::new(&mut head[..]);
        let _ = write!(w, "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n",
            st, reason, bl, if keep { "keep-alive" } else { "close" });
        let _ = w.write_str(core::str::from_utf8(&body[..bl]).unwrap_or(""));
        if w.overflow { 0 } else { w.len }
    };
    *c = Conn::Sending { hlen, hoff: 0, body: Src::Static(b""), boff: 0, keep, carry: 0, served: served.saturating_add(1) };
}

/// ADR 0089 D3 (bench `svcdeps`): HTTPS slot `k` has no open TLS session, so the live `tls.hello` probe may use the TLS
/// host's slot `k` (it opens, sends and closes within one call on core 0).
#[cfg(feature = "svcdeps")]
impl McNode {
    pub fn tls_idle(&self, k: usize) -> bool {
        !self.tls_open.get(k).copied().unwrap_or(true)
    }
}

/// ADR 0097 D5: the first certificate of a cloud machine comes while Mission Control runs already.
#[cfg(all(feature = "cloud", feature = "mctls", not(feature = "cm5")))]
impl McNode {
    /// Opens :443 as `new` does, once there is a certificate.
    fn https_on(&mut self) {
        if self.handles[CONNS].is_some() || !crate::tlshost::host().is_some_and(|h| h.ready) {
            return;
        }
        for i in CONNS..ALL {
            let rx = tcp::SocketBuffer::new(unsafe { &mut TCP_RX_BUF[i][..] });
            let tx = tcp::SocketBuffer::new(unsafe { &mut TCP_TX_BUF[i][..] });
            let mut s = tcp::Socket::new(rx, tx);
            reap_dead_peers(&mut s);
            if OWN_DOOR { let _ = s.listen(HTTPS_PORT); }
            self.handles[i] = Some(self.sockets.add(s));
        }
        kprint!(" [MC-TLS] HTTPS ready on :443\n");
    }
}

/// ADR 0089 A8: this machine's frames, and what it began with them.
#[cfg(feature = "srvgraph")]
impl McNode {
    /// `flush`, with what this machine may begin told before, and what it did begin after.
    fn flush_told(&mut self, mut tx: impl FnMut(&[u8]) -> bool) {
        #[cfg(feature = "vmgate")]
        if crate::srvgraph::BEGIN.swap(false, core::sync::atomic::Ordering::Relaxed) {
            self.begin_one();
        }
        let hook = crate::alerthook::get().map(|h| crate::srvgraph::alert(h.ip, h.port));
        let time = |ip: Option<[u8; 4]>| ip.filter(|_| self.leased).map(crate::srvgraph::time);
        let may = [self.dhcp.map(|_| crate::srvgraph::address([255; 4])), self.dhcp_at.map(crate::srvgraph::address), time(self.gw), time(Some(TIME_AT[0])), time(Some(TIME_AT[1])), hook, #[cfg(all(feature = "accounts", feature = "mcserve", not(feature = "cm5")))] crate::accounts::goes_to().map(|(ip, port)| crate::srvgraph::program(ip, port))];
        crate::srvgraph::allow(may.into_iter().flatten());
        self.flush(|f| {
            let taken = tx(f);
            if taken {
                crate::srvgraph::left(f);
            }
            taken
        });
        crate::srvgraph::beat();
    }

    /// The gate's own connection to a place that nothing allows: its SYN, twice.
    #[cfg(feature = "vmgate")]
    #[allow(static_mut_refs)]
    fn begin_one(&mut self) {
        let f = crate::srvgraph::segment(self.ip, self.mac, self.gw.unwrap_or([0; 4]), (38_999, 9), 1, 2);
        // SAFETY: as in `flush`: the serve loop alone uses the card's queue.
        let dev = unsafe { &mut DEV };
        for _ in 0..2 {
            if dev.txn < TXQ {
                dev.txq[dev.txn].0[..f.len()].copy_from_slice(&f);
                dev.txq[dev.txn].1 = f.len();
                dev.txn += 1;
            }
        }
    }
}
