// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! `GET /api/capabilities` — what this device can do, so Mission Control greys out (with the reason) or hides what
//! it cannot (UI contract from the Mission Control session, 2026-11-10):
//!   {"source":"manifest","schema":2,"granted":[ids],"denied":{id: one-line operator-facing reason}}
//! Every entry is a FACT of this build / this hardware, not a guess: runtime facts (the Wi-Fi AP actually came up,
//! WPA3 is configured) are set by the bring-up code; the denials carry the measured reason (metal evidence).

use crate::mcstate::JsonBuf;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed};

static WIFI_AP: AtomicBool = AtomicBool::new(false);
static WPA3: AtomicBool = AtomicBool::new(false);
/// ADR 0061 M8: hardware facts, MEASURED at boot (never assumed). 0 = not measured: then no `hardware` object.
static HW_RAM: AtomicU64 = AtomicU64::new(0);
static HW_CORES_FOUND: AtomicU32 = AtomicU32::new(0);
static HW_CORES_RUNNING: AtomicU32 = AtomicU32::new(1);
static HW_TRUNCATED: AtomicBool = AtomicBool::new(false);

/// RAM and cores as discovered from the firmware's device tree (`/memory`, `/cpus`). `truncated`: a table was full,
/// so the numbers are a lower bound and say so.
pub fn set_hardware(ram_bytes: u64, cores_found: u32, truncated: bool) {
    HW_RAM.store(ram_bytes, Relaxed);
    HW_CORES_FOUND.store(cores_found, Relaxed);
    HW_TRUNCATED.store(truncated, Relaxed);
}
/// Cores actually running heqk code (core 0 plus started worker cores). Only builds that start worker cores call
/// it (`smpboot` today); every other build runs on core 0 alone, which is the default.
#[cfg_attr(not(feature = "smp-gates"), allow(dead_code))]
pub fn set_cores_running(n: u32) {
    HW_CORES_RUNNING.store(n, Relaxed);
}

/// ADR 0073 D3: what metal proved about the radio, set at the AP bring-up (`R_*` bits). 0 = nothing known.
static RADIO: AtomicU32 = AtomicU32::new(0);
// The `R_*` radio-fact bits live in `aridrv` (compiled in every build; this module only with `netsvc`).
pub use crate::aridrv::{R_AIRTIME, R_BW40, R_BW80, R_CALIB, R_CSA_CROSS, R_CSA_SAME, R_DFS_AP, R_KNOWN, R_MON_CONC};

/// Set by the CM5 AP bring-up (and the self-test): unused in a QEMU-only flavour without the self-test.
#[cfg_attr(not(feature = "cm5"), allow(dead_code))]
pub fn set_radio(bits: u32) {
    RADIO.store(bits, Relaxed);
}

/// The radio ids granted / denied (with the measured reason), only when the AP is up.
fn for_each_radio(granted: &mut dyn FnMut(&str), denied: &mut dyn FnMut(&str, &str)) {
    if !WIFI_AP.load(Relaxed) {
        return;
    }
    let r = RADIO.load(Relaxed);
    let has = |b: u32| r & b != 0;
    if has(R_BW80) {
        granted("wifi_bw80");
    }
    if has(R_BW40) {
        granted("wifi_bw40");
    }
    if has(R_CSA_SAME) || has(R_CSA_CROSS) {
        granted("wifi_csa");
    } else {
        denied("wifi_csa", "Changing channel without disconnecting devices is not verified for this radio firmware");
    }
    if has(R_DFS_AP) {
        granted("wifi_dfs_ap");
    } else {
        denied("wifi_dfs_ap", "Radar detection was not confirmed by the radio at start-up, so radar-checked (DFS) channels are not used");
    }
    if has(R_MON_CONC) {
        granted("wifi_monitor");
    } else {
        denied("wifi_monitor", if has(R_KNOWN) {
            "This radio's firmware crashes if it monitors while serving the network (measured); Wi-Fi monitoring needs a second radio"
        } else {
            "Monitoring while serving the network is not verified for this radio firmware"
        });
    }
    if has(R_AIRTIME) {
        granted("wifi_airtime");
    } else {
        denied("wifi_airtime", "This radio cannot measure how busy a channel is; channel quality is estimated from neighbouring networks");
    }
    if has(R_CALIB) {
        granted("wifi_calibration");
    } else {
        denied("wifi_calibration", "Automatic Wi-Fi channel checks are not enabled on this build; the channel chosen at start-up is kept");
    }
}

/// The Wi-Fi AP is beaconing (set by the AP bring-up).
pub fn set_wifi_ap(up: bool) {
    WIFI_AP.store(up, Relaxed);
}
/// The AP runs a WPA3 mode (SAE + PMF).
pub fn set_wpa3(on: bool) {
    WPA3.store(on, Relaxed);
}

/// Always granted on heqk: the detection plane, Shield, the WAN uplink, DHCP + the DNS forwarder, per-device trust
/// and segmentation (in-kernel), IPv6, owner alerts, signed OS updates.
const ALWAYS: &[&str] = &["ids", "dns_filtering", "wan", "dhcp", "dns", "segmentation", "device_trust", "ipv6", "alerts", "os_update"];

/// Not available on this hardware / firmware — with the reason the owner sees.
const DENIED: &[(&str, &str)] = &[
    ("openvswitch", "Not used: heqk enforces segmentation in its own kernel, no Open vSwitch"),
    ("multi_wan", "One WAN port on this hardware"),
    ("guest_ssid", "This Wi-Fi firmware cannot run a second network; use an internet-only device policy instead"),
    ("lte_wan", "No cellular modem support yet"),
    ("planner", "No AI planner is configured on this device"),
];

/// The granted ids, in order, through `f`.
pub fn for_each_granted(f: &mut dyn FnMut(&str)) {
    for id in ALWAYS {
        f(id);
    }
    if WIFI_AP.load(Relaxed) {
        f("wifi_ap");
    }
    if WPA3.load(Relaxed) {
        f("wpa3");
    }
    for_each_radio(f, &mut |_, _| {});
}

/// `["ids",...]`
pub fn render_granted(w: &mut JsonBuf) {
    w.raw("[");
    let mut first = true;
    for_each_granted(&mut |id| {
        if !first {
            w.raw(",");
        }
        first = false;
        w.string(id);
    });
    w.raw("]");
}

/// The whole manifest document.
pub fn render(w: &mut JsonBuf) {
    w.raw("{\"source\":\"manifest\",\"schema\":2,\"granted\":");
    render_granted(w); #[cfg(feature = "graphsrv")] w.raw(",\"graph_labels\":true,\"graph_explain\":true,\"graph_forget\":true,\"graph_users\":true,\"graph_access\":true"); #[cfg(feature = "srvgraph")] w.raw(",\"graph_access\":true,\"graph_outgoing\":true"); #[cfg(feature = "actlog")] w.raw(",\"access_log\":true"); #[cfg(feature = "apps")] w.raw(",\"apps\":true"); // bench: this build has POST /api/graph/label
    w.raw(",\"denied\":{");
    let mut first = true;
    for (id, why) in DENIED {
        if *id == "wifi_ap" && WIFI_AP.load(Relaxed) {
            continue;
        }
        if !first {
            w.raw(",");
        }
        first = false;
        w.string(id);
        w.raw(":");
        w.string(why);
    }
    if !WIFI_AP.load(Relaxed) {
        if !first {
            w.raw(",");
        }
        w.raw("\"wifi_ap\":\"No Wi-Fi access point on this device or build\"");
    }
    for_each_radio(&mut |_| {}, &mut |id, why| {
        w.raw(",");
        w.string(id);
        w.raw(":");
        w.string(why);
    });
    #[cfg(feature = "kr2")] crate::wlboot::render_denied(w); w.raw("}"); // KR-2 K4: a workload not loaded, with its reason
    let ram = HW_RAM.load(Relaxed);
    if ram != 0 {
        // ADR 0061 M8: measured facts only; a truncated inventory is marked as a lower bound.
        w.raw(",\"hardware\":{\"source\":\"dtb\",\"ram_bytes\":");
        let _ = core::fmt::Write::write_fmt(w, format_args!("{}", ram));
        w.raw(",\"cores_discovered\":");
        let _ = core::fmt::Write::write_fmt(w, format_args!("{}", HW_CORES_FOUND.load(Relaxed)));
        w.raw(",\"cores_running\":");
        let _ = core::fmt::Write::write_fmt(w, format_args!("{}", HW_CORES_RUNNING.load(Relaxed)));
        w.raw(if HW_TRUNCATED.load(Relaxed) { ",\"lower_bound\":true}" } else { "}" });
    }
    w.raw("}");
}

/// [P-caps]
pub fn selftest() -> bool {
    let mut b = [0u8; 2048];
    let mut w = JsonBuf::new(&mut b[..]);
    set_wifi_ap(false);
    render(&mut w);
    let n = w.len;
    let s = core::str::from_utf8(&b[..n]).unwrap_or("");
    let off = s.starts_with("{\"source\":\"manifest\",\"schema\":2,\"granted\":[\"ids\",") && s.contains("\"wifi_ap\":\"No Wi-Fi") && !s.contains("\"wifi_ap\",") && s.ends_with("}}");
    let mut b2 = [0u8; 2048];
    let mut w2 = JsonBuf::new(&mut b2[..]);
    set_wifi_ap(true);
    set_wpa3(true);
    render(&mut w2);
    let n2 = w2.len;
    let s2 = core::str::from_utf8(&b2[..n2]).unwrap_or("");
    let on = s2.contains("\"wifi_ap\",\"wpa3\"]") && !s2.contains("\"wifi_ap\":") && s2.contains("\"guest_ssid\":\"This Wi-Fi firmware");
    // ADR 0073: the radio facts metal proved (7.45.265: 40/80, same-block CSA, radar confirmed, ARI on; no AP+monitor,
    // no airtime) — granted / denied with the measured reason, and nothing about the radio while the AP is down
    set_radio(R_KNOWN | R_BW40 | R_BW80 | R_CSA_SAME | R_DFS_AP | R_CALIB);
    let mut b3 = [0u8; 2048];
    let mut w3 = JsonBuf::new(&mut b3[..]);
    render(&mut w3);
    let n3 = w3.len;
    let s3 = core::str::from_utf8(&b3[..n3]).unwrap_or("");
    let radio = s3.contains("\"wpa3\",\"wifi_bw80\",\"wifi_bw40\",\"wifi_csa\",\"wifi_dfs_ap\",\"wifi_calibration\"]")
        && s3.contains("\"wifi_monitor\":\"This radio's firmware crashes") && s3.contains("\"wifi_airtime\":\"This radio cannot measure")
        && s3.ends_with("}");
    set_radio(0);
    let mut b4 = [0u8; 2048];
    let mut w4 = JsonBuf::new(&mut b4[..]);
    render(&mut w4);
    let n4 = w4.len;
    let s4 = core::str::from_utf8(&b4[..n4]).unwrap_or("");
    let unknown = s4.contains("\"wifi_csa\":\"Changing channel without disconnecting devices is not verified")
        && s4.contains("\"wifi_calibration\":\"Automatic Wi-Fi channel checks are not enabled") && !s4.contains("\"wifi_bw80\"");
    set_wifi_ap(false);
    let none = {
        let mut b5 = [0u8; 2048];
        let mut w5 = JsonBuf::new(&mut b5[..]);
        set_radio(R_KNOWN | R_BW80);
        render(&mut w5);
        let n5 = w5.len;
        let s5 = core::str::from_utf8(&b5[..n5]).unwrap_or("");
        !s5.contains("wifi_bw80") && !s5.contains("wifi_monitor")
    };
    set_radio(0);
    set_wifi_ap(false);
    set_wpa3(false);
    let pass = off && on && radio && unknown && none;
    arch_aarch64::_print(format_args!(" [P-caps-radio] {} — ADR 0073 radio facts in the manifest: audited firmware -> 40/80, CSA, DFS-AP, calibration granted; monitor + airtime denied with the measured reason={} | unknown firmware -> CSA / calibration denied, no width claims={} | AP down -> no radio ids={}\n",
        if radio && unknown && none { "PASS" } else { "FAIL" }, radio, unknown, none));
    arch_aarch64::_print(format_args!(
        " [P-caps] {} — GET /api/capabilities (UI contract: source manifest, schema 2, granted ids, denied id -> reason): no AP -> wifi_ap denied with a reason={} | AP + WPA3 up -> granted, guest_ssid denied with the measured firmware reason={}\n",
        if pass { "PASS" } else { "FAIL" }, off, on
    ));
    pass
}
