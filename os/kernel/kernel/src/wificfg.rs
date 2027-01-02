// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! `WIFI.TXT` — the AP's network settings from the boot partition (parity gap G20). Until now the SSID
//! was hard-coded ("heqk-ap") and the PSK a build-time env var, so changing either meant a rebuild.
//!
//! Operator-signed (`WIFI.SIG`, magic HQWSIG1 / tag HQWIF1 — never interchangeable with the other signed
//! files) so a stolen or swapped card cannot repoint the network. Format, one `key=value` per line:
//!   ssid=Home Network          1..32 bytes, printable (spaces allowed, no control characters)
//!   psk=correct horse battery  WPA2: 8..63 printable ASCII, or exactly 64 hex digits (a raw PMK)
//!   channel=40                 2.4 GHz 1..13, 5 GHz 36/40/44/48 (UNII-1); default: auto. DFS channels are reached only
//!                              by auto (radar detection confirmed by the firmware, then its CAC — ADR 0073 D4), never pinned
//!   security=wpa3-transition   wpa2 | wpa3 (SAE only, PMF required) | wpa3-transition (WPA2-PSK + SAE, PMF
//!                              capable); default: wpa3-transition (operator 2026-11-10). Transition serves WPA3 (SAE + PMF) and WPA2-only (PSK) stations
//!                              on the same BSS (metal 2026-11-10).
//!                              SAE needs the passphrase: with a 64-hex PMK only `wpa2` is accepted.
//!   max_clients=16              1..64 associated stations at once (the firmware's `maxassoc`); default: firmware's
//!   country=DE                  ISO 3166-1 alpha-2 regulatory country (ADR 0073 D4 / G50): the operator's authority
//!                              (a GeoIP / MCC / timezone guess only ever suggests). Applied at boot with the radio down;
//!                              a change takes effect on the next boot. Default: the image's country (RO)
//!   utc_offset=+02:00           local time for the Wi-Fi calibration window (ADR 0073 D7 c / G54), -12:00..+14:00 in
//!                              15-minute steps; default: UTC
//! Anything invalid → the file is refused whole and the build-time defaults stay (never half-applied).
//! Honest limitation: the PSK sits on the boot partition in the clear, like any WPA2 appliance config;
//! physical possession of the card is the same exposure as the build-time PSK in the image.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WifiCfg {
    pub ssid: [u8; 32],
    pub ssid_len: u8,
    pub psk: [u8; 64],
    pub psk_len: u8,
    /// 0 = automatic.
    pub channel: u8,
    /// `SEC_*` below; `SEC_DEFAULT` = the build's default.
    pub security: u8,
    /// Associated-station cap (0 = the firmware's default).
    pub max_clients: u8,
    /// Regulatory country, ISO alpha-2 (`[0, 0]` = not set: the image's).
    pub country: [u8; 2],
    /// Local-time offset for the calibration window, minutes ([`UTC_OFFSET_UNSET`] = not set: UTC).
    pub utc_offset_min: i16,
}

pub const UTC_OFFSET_UNSET: i16 = i16::MIN;

/// `±HH:MM`, -12:00..+14:00, minutes a multiple of 15 → minutes.
fn parse_utc_offset(v: &[u8]) -> Option<i16> {
    if v.len() != 6 || v[3] != b':' || !(v[0] == b'+' || v[0] == b'-') {
        return None;
    }
    let d = |b: u8| if b.is_ascii_digit() { Some((b - b'0') as i16) } else { None };
    let (h, m) = (d(v[1])? * 10 + d(v[2])?, d(v[4])? * 10 + d(v[5])?);
    if m >= 60 || m % 15 != 0 {
        return None;
    }
    let t = h * 60 + m;
    let t = if v[0] == b'-' { -t } else { t };
    if !(-12 * 60..=14 * 60).contains(&t) {
        return None;
    }
    Some(t)
}

pub const SEC_WPA2: u8 = 0;
pub const SEC_WPA3: u8 = 1;
pub const SEC_WPA3_TRANSITION: u8 = 2;
pub const SEC_DEFAULT: u8 = 0xff;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CfgErr {
    Missing(&'static str),
    BadSsid,
    BadPsk,
    BadChannel,
    BadSecurity,
    BadMaxClients,
    BadCountry,
    BadUtcOffset,
    UnknownKey,
    Duplicate,
}

pub fn parse(text: &[u8]) -> Result<WifiCfg, CfgErr> {
    let mut c = WifiCfg { ssid: [0; 32], ssid_len: 0, psk: [0; 64], psk_len: 0, channel: 0, security: SEC_DEFAULT, max_clients: 0,
        country: [0; 2], utc_offset_min: UTC_OFFSET_UNSET };
    let (mut have_ssid, mut have_psk, mut have_ch, mut have_sec, mut have_max) = (false, false, false, false, false);
    let (mut have_cc, mut have_utc) = (false, false);
    for raw in text.split(|&b| b == b'\n') {
        let line = raw.strip_suffix(b"\r").unwrap_or(raw);
        let line = line.split(|&b| b == 0).next().unwrap_or(&[]);
        if line.iter().all(|b| b.is_ascii_whitespace()) || line.first() == Some(&b'#') {
            continue;
        }
        let eq = line.iter().position(|&b| b == b'=').ok_or(CfgErr::UnknownKey)?;
        let (k, v) = (&line[..eq], &line[eq + 1..]);
        match k {
            b"ssid" => {
                if have_ssid {
                    return Err(CfgErr::Duplicate);
                }
                if v.is_empty() || v.len() > 32 || !v.iter().all(|&b| (0x20..0x7f).contains(&b)) {
                    return Err(CfgErr::BadSsid);
                }
                c.ssid[..v.len()].copy_from_slice(v);
                c.ssid_len = v.len() as u8;
                have_ssid = true;
            }
            b"psk" => {
                if have_psk {
                    return Err(CfgErr::Duplicate);
                }
                let hex64 = v.len() == 64 && v.iter().all(|b| b.is_ascii_hexdigit());
                let pass = (8..=63).contains(&v.len()) && v.iter().all(|&b| (0x20..0x7f).contains(&b));
                if !hex64 && !pass {
                    return Err(CfgErr::BadPsk);
                }
                c.psk[..v.len()].copy_from_slice(v);
                c.psk_len = v.len() as u8;
                have_psk = true;
            }
            b"channel" => {
                if have_ch {
                    return Err(CfgErr::Duplicate);
                }
                let ch = if v == b"auto" {
                    0
                } else {
                    core::str::from_utf8(v).ok().and_then(|s| s.parse::<u8>().ok()).ok_or(CfgErr::BadChannel)?
                };
                if !(ch == 0 || (1..=13).contains(&ch) || matches!(ch, 36 | 40 | 44 | 48)) {
                    return Err(CfgErr::BadChannel);
                }
                c.channel = ch;
                have_ch = true;
            }
            b"security" => {
                if have_sec {
                    return Err(CfgErr::Duplicate);
                }
                c.security = match v {
                    b"wpa2" => SEC_WPA2,
                    b"wpa3" => SEC_WPA3,
                    b"wpa3-transition" => SEC_WPA3_TRANSITION,
                    _ => return Err(CfgErr::BadSecurity),
                };
                have_sec = true;
            }
            b"max_clients" => {
                if have_max {
                    return Err(CfgErr::Duplicate);
                }
                let n = core::str::from_utf8(v).ok().and_then(|s| s.parse::<u8>().ok()).ok_or(CfgErr::BadMaxClients)?;
                if !(1..=64).contains(&n) {
                    return Err(CfgErr::BadMaxClients);
                }
                c.max_clients = n;
                have_max = true;
            }
            b"country" => {
                if have_cc {
                    return Err(CfgErr::Duplicate);
                }
                if v.len() != 2 || !hal::ari::country_valid([v[0], v[1]]) {
                    return Err(CfgErr::BadCountry);
                }
                c.country = [v[0], v[1]];
                have_cc = true;
            }
            b"utc_offset" => {
                if have_utc {
                    return Err(CfgErr::Duplicate);
                }
                c.utc_offset_min = parse_utc_offset(v).ok_or(CfgErr::BadUtcOffset)?;
                have_utc = true;
            }
            _ => return Err(CfgErr::UnknownKey),
        }
    }
    // SAE derives its password element from the passphrase itself: a raw 64-hex PMK cannot do WPA3
    if (c.security == SEC_WPA3 || c.security == SEC_WPA3_TRANSITION) && c.psk_len == 64 {
        return Err(CfgErr::BadSecurity);
    }
    if !have_ssid {
        return Err(CfgErr::Missing("ssid"));
    }
    if !have_psk {
        return Err(CfgErr::Missing("psk"));
    }
    Ok(c)
}

fn signed_message(gen: u64, len: u64, digest: &[u8; 32]) -> [u8; 54] {
    let mut m = [0u8; 54];
    m[..6].copy_from_slice(b"HQWIF1");
    m[6..14].copy_from_slice(&gen.to_le_bytes());
    m[14..22].copy_from_slice(&len.to_le_bytes());
    m[22..].copy_from_slice(digest);
    m
}

/// Verify WIFI.SIG over `body` with the operator key. Returns (generation, signed length).
pub fn check_sig(sig: &[u8], key: &[u8; 32], body: &[u8]) -> Option<(u64, usize)> {
    if sig.len() < 120 || &sig[..8] != b"HQWSIG1\0" {
        return None;
    }
    let gen = u64::from_le_bytes(sig[8..16].try_into().ok()?);
    let len = u64::from_le_bytes(sig[16..24].try_into().ok()?) as usize;
    if len > body.len() {
        return None;
    }
    let d = boot_abi::sha256::digest(&body[..len]);
    if d[..] != sig[24..56] {
        return None;
    }
    let pk = ed25519_compact::PublicKey::from_slice(key).ok()?;
    let s = ed25519_compact::Signature::from_slice(&sig[56..120]).ok()?;
    pk.verify(&signed_message(gen, len as u64, &d)[..], &s).ok()?;
    Some((gen, len))
}

/// Boot: WIFI.TXT (≤ 1 KiB) [+ WIFI.SIG when an operator key is compiled in]. None = no file (defaults).
pub fn load<D: hal::BlockDev>(dev: &D) -> Option<Result<WifiCfg, CfgErr>> {
    // ADR 0059 step 3: the wifi section of the HQCFG1 bundle in force (verified by cfgd)
    if let Some(w) = crate::cfgd::section(crate::cfgbundle::KIND_WIFI) {
        return Some(parse(w));
    }
    let mut sec = [0u8; 512];
    dev.read_block(0, &mut sec).ok()?;
    let p1 = crate::store::parse_mbr(&sec)[0].start;
    if p1 == 0 {
        return None;
    }
    let (lba, n) = crate::artstore::locate(dev, p1, b"WIFI    TXT")?;
    let mut buf = [0u8; 1024];
    for k in 0..(n as usize).min(2) {
        dev.read_block(lba + k as u64, &mut sec).ok()?;
        buf[k * 512..k * 512 + 512].copy_from_slice(&sec);
    }
    let mut body: &[u8] = &buf;
    // the device's EFFECTIVE operator key (the pinned anchor, like POLICY / WAN / the packs), not only the image's
    if crate::policysig::config_key().is_some() {
        let mut sig = [0u8; 512];
        let keys = crate::policysig::config_keys(crate::artstore::from_store(dev, p1, crate::artstore::Ty::Wifi));
        let ok = crate::artstore::locate(dev, p1, b"WIFI    SIG")
            .and_then(|(l, _)| dev.read_block(l, &mut sig).ok())
            .and_then(|_| keys.iter().flatten().find_map(|k| check_sig(&sig, k, &buf)))
            // ADR 0059 Phase 0.3: a generation below the WIFI floor is a replay — refused like a bad signature
            .filter(|&(g, _)| {
                #[cfg(feature = "p15-write")]
                if let Err(floor) = crate::anchor::accept_cfg(crate::anchor::CfgTy::Wifi, g, crate::artstore::from_store(dev, p1, crate::artstore::Ty::Wifi)) {
                    arch_aarch64::_print(format_args!(" [WIFI] WIFI.TXT generation {} is below the floor {} — a replayed older file, REFUSED\n", g, floor));
                    return false;
                }
                let _ = g;
                true
            });
        match ok {
            Some((_, len)) => body = &buf[..len],
            None => {
                // ADR 0058: a refused staged copy falls back to the boot partition's WIFI.TXT for this boot
                // ADR 0059 Phase 0.4: active half -> the other (previous) half -> the boot-partition copy
                if crate::artstore::fallback_step(dev, p1, crate::artstore::Ty::Wifi) {
                    return load(dev);
                }
                return Some(Err(CfgErr::Missing("valid WIFI.SIG")));
            }
        }
    }
    let c = parse(body);
    if let Ok(mut kept) = c {
        hal::wpaauth::wipe(&mut kept.psk);
        // SAFETY: core 0, at boot and before a live change
        unsafe { *core::ptr::addr_of_mut!(FROM_FILE) = Some(kept) };
    }
    Some(c)
}

/// What the WIFI.TXT in force says, without its password.
static mut FROM_FILE: Option<WifiCfg> = None;

/// What the owner has chosen for the Wi-Fi, in the words of the file: the bundle in force, or else WIFI.TXT. What is not there, the device
/// decides by itself. `None`: neither says anything (the setup network). The password is not in it.
#[cfg(feature = "netsvc")]
pub fn chosen() -> Option<WifiCfg> {
    let Some(section) = crate::cfgd::section(crate::cfgbundle::KIND_WIFI) else {
        // SAFETY: core 0
        return unsafe { *core::ptr::addr_of!(FROM_FILE) };
    };
    let mut c = parse(section).ok()?;
    hal::wpaauth::wipe(&mut c.psk);
    Some(c)
}

/// `{"channel":"40","country":"DE",...}`: only what was chosen, each as the file writes it.
#[cfg(feature = "netsvc")]
pub fn render_chosen(c: Option<WifiCfg>, w: &mut crate::mcstate::JsonBuf) {
    use core::fmt::Write;
    let Some(c) = c else { return w.raw("null") };
    let _ = write!(w, "{{\"psk_set\":{}", c.psk_len != 0);
    if c.channel != 0 {
        let _ = write!(w, ",\"channel\":\"{}\"", c.channel);
    }
    if let Some(word) = word(c.security) {
        let _ = write!(w, ",\"security\":\"{}\"", word);
    }
    if c.max_clients != 0 {
        let _ = write!(w, ",\"max_clients\":\"{}\"", c.max_clients);
    }
    if c.country != [0, 0] {
        let _ = write!(w, ",\"country\":\"{}\"", core::str::from_utf8(&c.country).unwrap_or("??"));
    }
    if c.utc_offset_min != UTC_OFFSET_UNSET {
        let m = c.utc_offset_min.unsigned_abs();
        let _ = write!(w, ",\"utc_offset\":\"{}{:02}:{:02}\"", if c.utc_offset_min < 0 { '-' } else { '+' }, m / 60, m % 60);
    }
    w.raw("}");
}

/// `security=` of the file. `None`: not said.
#[cfg(feature = "netsvc")]
fn word(security: u8) -> Option<&'static str> {
    match security {
        SEC_WPA2 => Some("wpa2"),
        SEC_WPA3 => Some("wpa3"),
        SEC_WPA3_TRANSITION => Some("wpa3-transition"),
        _ => None,
    }
}

/// The security that the radio runs: for people, and in the word of the file.
#[cfg(feature = "netsvc")]
pub fn running() -> (&'static str, &'static str) {
    #[cfg(all(feature = "cm5", feature = "wpa3"))]
    let mode = arch_aarch64::cyw43::ap_security();
    #[cfg(not(all(feature = "cm5", feature = "wpa3")))]
    let mode = SEC_WPA2;
    (match mode { SEC_WPA3 => "WPA3-SAE", SEC_WPA3_TRANSITION => "WPA2-PSK + WPA3-SAE", _ => "WPA2-PSK" }, word(mode).unwrap_or("wpa2"))
}

/// `[P-wificfg]`
pub fn selftest() -> bool {
    use ed25519_compact::{KeyPair, Seed};
    let good = parse(b"# home\nssid=Home Network\npsk=correct horse battery\nchannel=40\n");
    let good_ok = good.is_ok_and(|c| &c.ssid[..c.ssid_len as usize] == b"Home Network" && &c.psk[..c.psk_len as usize] == b"correct horse battery" && c.channel == 40);
    let auto = parse(b"ssid=x\npsk=12345678\r\n").is_ok_and(|c| c.channel == 0) && parse(b"ssid=x\npsk=12345678\nchannel=auto\n").is_ok();
    let hex = parse(b"ssid=x\npsk=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n").is_ok();
    let refused = parse(b"ssid=x\npsk=short\n") == Err(CfgErr::BadPsk)
        && parse(b"ssid=x\npsk=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdeg\n") == Err(CfgErr::BadPsk)
        && parse(b"ssid=\npsk=12345678\n") == Err(CfgErr::BadSsid)
        && parse(b"ssid=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\npsk=12345678\n") == Err(CfgErr::BadSsid)
        && parse(b"ssid=x\x01y\npsk=12345678\n") == Err(CfgErr::BadSsid)
        && parse(b"ssid=x\npsk=12345678\nchannel=52\n") == Err(CfgErr::BadChannel)
        && parse(b"ssid=x\npsk=12345678\nchannel=14\n") == Err(CfgErr::BadChannel)
        && parse(b"ssid=x\nssid=y\npsk=12345678\n") == Err(CfgErr::Duplicate)
        && parse(b"ssid=x\npsk=12345678\nmode=open\n") == Err(CfgErr::UnknownKey)
        && parse(b"psk=12345678\n") == Err(CfgErr::Missing("ssid"))
        && parse(b"ssid=x\n") == Err(CfgErr::Missing("psk"));
    // ADR 0073 G50 / G54: the regulatory country and the calibration window's local time
    let geo = parse(b"ssid=x\npsk=12345678\ncountry=DE\nutc_offset=+02:00\n").is_ok_and(|c| c.country == *b"DE" && c.utc_offset_min == 120)
        && parse(b"ssid=x\npsk=12345678\n").is_ok_and(|c| c.country == [0, 0] && c.utc_offset_min == UTC_OFFSET_UNSET)
        && parse(b"ssid=x\npsk=12345678\nutc_offset=-03:30\n").is_ok_and(|c| c.utc_offset_min == -210)
        && parse(b"ssid=x\npsk=12345678\nutc_offset=+14:00\n").is_ok_and(|c| c.utc_offset_min == 840)
        && parse(b"ssid=x\npsk=12345678\ncountry=de\n") == Err(CfgErr::BadCountry)
        && parse(b"ssid=x\npsk=12345678\ncountry=XZ\n") == Err(CfgErr::BadCountry)
        && parse(b"ssid=x\npsk=12345678\ncountry=DEU\n") == Err(CfgErr::BadCountry)
        && parse(b"ssid=x\npsk=12345678\ncountry=DE\ncountry=GB\n") == Err(CfgErr::Duplicate)
        && parse(b"ssid=x\npsk=12345678\nutc_offset=+02:10\n") == Err(CfgErr::BadUtcOffset)
        && parse(b"ssid=x\npsk=12345678\nutc_offset=+15:00\n") == Err(CfgErr::BadUtcOffset)
        && parse(b"ssid=x\npsk=12345678\nutc_offset=2:00\n") == Err(CfgErr::BadUtcOffset);
    let refused = refused && geo;
    let kp = KeyPair::from_seed(Seed::new([0x91; 32]));
    let pk: [u8; 32] = *kp.pk;
    let body: &[u8] = b"ssid=Home\npsk=correct horse battery\n";
    let d = boot_abi::sha256::digest(body);
    let mut sig = [0u8; 512];
    sig[..8].copy_from_slice(b"HQWSIG1\0");
    sig[8..16].copy_from_slice(&1u64.to_le_bytes());
    sig[16..24].copy_from_slice(&(body.len() as u64).to_le_bytes());
    sig[24..56].copy_from_slice(&d);
    sig[56..120].copy_from_slice(kp.sk.sign(&signed_message(1, body.len() as u64, &d)[..], None).as_ref());
    let sig_ok = check_sig(&sig, &pk, body) == Some((1, body.len()));
    let mut t = [0u8; 64];
    t[..body.len()].copy_from_slice(body);
    t[6] ^= 1;
    let sig_t = check_sig(&sig, &pk, &t[..body.len()]).is_none();
    let mut x = sig;
    x[..8].copy_from_slice(b"HQBSIG1\0");
    let sig_x = check_sig(&x, &pk, body).is_none();
    // security: default = the build's; wpa2 / wpa3 / wpa3-transition; unknown refused; a 64-hex PMK cannot do SAE
    let sec = parse(b"ssid=x\npsk=12345678\n").is_ok_and(|c| c.security == SEC_DEFAULT)
        && parse(b"ssid=x\npsk=12345678\nsecurity=wpa2\n").is_ok_and(|c| c.security == SEC_WPA2)
        && parse(b"ssid=x\npsk=12345678\nsecurity=wpa3\n").is_ok_and(|c| c.security == SEC_WPA3)
        && parse(b"ssid=x\npsk=12345678\nsecurity=wpa3-transition\n").is_ok_and(|c| c.security == SEC_WPA3_TRANSITION)
        && parse(b"ssid=x\npsk=12345678\nsecurity=wep\n") == Err(CfgErr::BadSecurity)
        && parse(b"ssid=x\npsk=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\nsecurity=wpa3\n") == Err(CfgErr::BadSecurity)
        && parse(b"ssid=x\npsk=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\nsecurity=wpa2\n").is_ok();
    let maxc = parse(b"ssid=x\npsk=12345678\nmax_clients=16\n").is_ok_and(|c| c.max_clients == 16)
        && parse(b"ssid=x\npsk=12345678\n").is_ok_and(|c| c.max_clients == 0)
        && parse(b"ssid=x\npsk=12345678\nmax_clients=0\n") == Err(CfgErr::BadMaxClients)
        && parse(b"ssid=x\npsk=12345678\nmax_clients=65\n") == Err(CfgErr::BadMaxClients)
        && parse(b"ssid=x\npsk=12345678\nmax_clients=many\n") == Err(CfgErr::BadMaxClients);
    // what the device says about it: only what was chosen, in the words of the file, and never the password
    #[cfg(feature = "netsvc")]
    let maxc = maxc && {
        let says = |text: &[u8], want: &str| {
            let mut b = [0u8; 256];
            let mut w = crate::mcstate::JsonBuf::new(&mut b);
            render_chosen(parse(text).ok(), &mut w);
            w.bytes() == want.as_bytes()
        };
        says(b"ssid=x\npsk=12345678\n", "{\"psk_set\":true}")
            && says(b"ssid=x\npsk=12345678\nchannel=auto\n", "{\"psk_set\":true}")
            && says(b"ssid=x\npsk=12345678\nchannel=40\nsecurity=wpa3-transition\nmax_clients=16\ncountry=DE\nutc_offset=-03:30\n",
                "{\"psk_set\":true,\"channel\":\"40\",\"security\":\"wpa3-transition\",\"max_clients\":\"16\",\"country\":\"DE\",\"utc_offset\":\"-03:30\"}")
            && says(b"no file", "null")
    };
    let pass = good_ok && auto && hex && refused && sig_ok && sig_t && sig_x && sec && maxc;
    arch_aarch64::_print(format_args!(
        " [P-wificfg] {} — WIFI.TXT (parity G20: SSID/PSK/channel without a rebuild): valid file={} auto channel={} raw 64-hex PMK={} | refused whole: short/long/non-hex PSK, empty/33-byte/control-char SSID, DFS ch 52 + ch 14, duplicates, unknown keys, missing keys, country= (ISO alpha-2, no world code) + utc_offset= (±HH:MM, 15-min steps, -12..+14) ={} | WIFI.SIG ok={} tampered refused={} other-file signature refused={} | security= wpa2/wpa3/wpa3-transition, unknown refused, a 64-hex PMK refused for SAE ={} | max_clients 1..64 (0 / 65 / text refused)={}\n",
        if pass { "PASS" } else { "FAIL" }, good_ok, auto, hex, refused, sig_ok, sig_t, sig_x, sec, maxc
    ));
    pass
}
