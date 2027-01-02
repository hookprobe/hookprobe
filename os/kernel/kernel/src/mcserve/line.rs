// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The one connection that an installed program has to the outside, as this machine's network has it (ADR 0095 A1). See `accounts`.
use super::*;
use crate::accounts;
use hal::appwire::Net;

/// One record of TLS and what comes behind it.
static mut RX: [u8; 20 * 1024] = [0; 20 * 1024];
static mut TX: [u8; 8 * 1024] = [0; 8 * 1024];
static mut SOCKET: Option<SocketHandle> = None;
/// Nothing else of this machine begins from here: another number for each connection, so that the other side takes none for the one before.
const PORTS: core::ops::Range<u16> = 28_000..32_000;
const _: () = assert!(PORTS.end <= ALERT_PORTS.start && (NTP_LOCAL_PORT < PORTS.start || NTP_LOCAL_PORT >= PORTS.end));
static mut PORT: u16 = 0;

struct Line<'a> {
    s: &'a mut tcp::Socket<'static>,
    cx: &'a mut smoltcp::iface::Context,
}
impl Net for Line<'_> {
    fn open(&mut self) -> bool {
        let Some((ip, port)) = accounts::goes_to() else { return false };
        self.s.abort();
        // SAFETY: core 0 only, and nothing below takes it
        let from = unsafe { &mut *core::ptr::addr_of_mut!(PORT) };
        *from = if PORTS.contains(&from.wrapping_add(1)) { *from + 1 } else { PORTS.start };
        self.s.connect(self.cx, (IpAddress::v4(ip[0], ip[1], ip[2], ip[3]), port), *from).is_ok()
    }
    fn is_open(&self) -> bool {
        self.s.may_send()
    }
    fn is_gone(&self) -> bool {
        // while it opens it can receive nothing yet
        !matches!(self.s.state(), tcp::State::SynSent | tcp::State::SynReceived) && !self.s.may_recv()
    }
    fn send(&mut self, bytes: &[u8]) -> usize {
        self.s.send_slice(bytes).unwrap_or(0)
    }
    fn peek(&mut self, to: &mut [u8]) -> usize {
        self.s.peek_slice(to).unwrap_or(0)
    }
    fn take(&mut self, mut n: usize) {
        // the buffer is a ring: what came may lie in two parts
        while n > 0 {
            match self.s.recv(|b| (b.len().min(n), b.len().min(n))) {
                Ok(k) if k > 0 => n -= k,
                _ => return,
            }
        }
    }
    fn close(&mut self) {
        self.s.abort();
    }
}

impl McNode {
    pub(super) fn line_step(&mut self, st: &McState, now_ms: i64) {
        // SAFETY: core 0 only; the buffers are taken once, with the socket
        let at = *unsafe { &mut *core::ptr::addr_of_mut!(SOCKET) }.get_or_insert_with(|| {
            let (rx, tx) = unsafe { (&mut *core::ptr::addr_of_mut!(RX), &mut *core::ptr::addr_of_mut!(TX)) };
            let mut s = tcp::Socket::new(tcp::SocketBuffer::new(&mut rx[..]), tcp::SocketBuffer::new(&mut tx[..]));
            s.set_nagle_enabled(false);
            reap_dead_peers(&mut s); // somebody who signs in should not be the one who finds out that nobody is there any more
            self.sockets.add(s)
        });
        let clock = st.clock_synced.then(|| st.epoch_ms(cntpct()) / 1000);
        let mut net = Line { s: self.sockets.get_mut::<tcp::Socket>(at), cx: self.iface.context() };
        // without an address of its own it has nowhere to open it from, and does not know which address is its own
        if self.leased {
            accounts::beat(now_ms.max(0) as u64, clock, self.ip, &mut net);
        }
    }
}
