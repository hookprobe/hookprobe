// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! hsp-measure: one object up to a heqk device's storage service and back over a real link, timed.
//!
//! ```text
//! hsp-measure --node IP:7654 --key-file F [--mib N] [--chunk-kb K] [--window BLOCKS]
//!             [--object N] [--base GENERATION] [--namespace N] [--keep] [--wait SECONDS] [--runs N]
//! ```
//!
//! The key file is the one `htp-probe pair` wrote: the device must be paired and confirmed by the owner. The
//! object (default number 0x4d454153, 1 MiB in chunks of 64 kB, 16 blocks a command) is a pattern; it is read
//! back and compared, then deleted unless `--keep`. `--base` is the generation the object has now (0: none).
//!
//! `--runs N` (1 to 100) stores the object N times in one session, each time over the last; the lines of a run
//! follow a `RUN` line. A first run that is slower than the rest in one session is not the handshake.
//!
//! A node bounds the chunks of one object: the kernel's bench service takes 32 (`el0-stor`, `HASHES`), so 16 MiB
//! there needs `--chunk-kb 512` or more. More is refused as too large, and the tool says so.
//!
//! One line a figure, on standard output; `RESULT ok` last and exit code 0 when every byte came back.
use hsp_client::BLOCK;
use hsp_link::device::Device;
use hsp_measure::{run, OsEntropy, Phase, Plan, Udp, WINDOW_MAX};
use htp_noise::entropy::EntropySource;
use htp_noise::ResponderPub;
use std::net::SocketAddr;

fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 || !s.is_ascii() {
        return None;
    }
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()).collect()
}

/// The key file of `htp-probe`: `seed=`, `node_x25519=`, `node_mlkem768=`, hex, one a line.
fn key_file(path: &str) -> Result<([u8; 32], [u8; 32], Vec<u8>), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let (mut seed, mut x, mut ek) = (None, None, None);
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else { continue };
        let v = unhex(v).ok_or_else(|| format!("{path}: {k} is not hex"))?;
        match k.trim() {
            "seed" => seed = Some(v),
            "node_x25519" => x = Some(v),
            "node_mlkem768" => ek = Some(v),
            _ => {}
        }
    }
    let seed = seed.and_then(|s| <[u8; 32]>::try_from(s).ok()).ok_or_else(|| format!("{path}: no 32-byte seed"))?;
    let x = x.and_then(|x| <[u8; 32]>::try_from(x).ok()).ok_or_else(|| format!("{path}: no node keys (pair first)"))?;
    Ok((seed, x, ek.ok_or_else(|| format!("{path}: no node keys (pair first)"))?))
}

fn phase(name: &str, p: &Phase, bytes: u64) {
    let rate = if p.ms > 0 { bytes as f64 * 8.0 / 1e6 / (p.ms as f64 / 1e3) } else { 0.0 };
    println!("{name} {} ms ({rate:.2} Mbit/s), {} commands, median {} ms, worst {} ms, first {} ms, last {} ms", p.ms, p.commands.len(), p.median(), p.worst(), p.first(), p.last());
}

fn main_inner(argv: &[String]) -> Result<(), String> {
    let (mut node, mut key, mut mib, mut chunk_kb, mut wait_s, mut keep, mut runs) = (None, None, 1u64, 64u64, 20i64, false, 1u64);
    let mut plan = Plan { namespace: 1, object: 0x4d45_4153, base: 0, blocks: 0, chunk: 0, window: 16, delete: true, connect_ms: 0, command_ms: 120_000, seed: 0 };
    let mut it = argv.iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().cloned().ok_or_else(|| format!("{a} needs a value"));
        let num = |v: String| v.parse::<u64>().map_err(|e| format!("{a}: {e}"));
        match a.as_str() {
            "--node" => node = Some(val()?.parse::<SocketAddr>().map_err(|e| format!("--node: {e}"))?),
            "--key-file" => key = Some(val()?),
            "--mib" => mib = num(val()?)?,
            "--chunk-kb" => chunk_kb = num(val()?)?,
            "--window" => plan.window = num(val()?)? as u32,
            "--object" => plan.object = num(val()?)? as u32,
            "--base" => plan.base = num(val()?)?,
            "--namespace" => plan.namespace = num(val()?)? as u8,
            "--wait" => wait_s = num(val()?)? as i64,
            "--keep" => keep = true,
            "--runs" => runs = num(val()?)?,
            _ => return Err(format!("unknown argument {a}")),
        }
    }
    let node = node.ok_or("--node IP:PORT is needed")?;
    let key = key.ok_or("--key-file F is needed")?;
    if chunk_kb == 0 || chunk_kb % 4 != 0 || mib == 0 {
        return Err("--chunk-kb is a multiple of 4, and --mib is not 0".into());
    }
    (plan.blocks, plan.chunk, plan.delete, plan.connect_ms) = (mib * 256, (chunk_kb / 4) as u32, !keep, wait_s * 1000);
    if plan.window == 0 || plan.window > WINDOW_MAX {
        return Err(format!("--window is 1 to {WINDOW_MAX} blocks"));
    }
    if runs == 0 || runs > 100 {
        return Err("--runs is 1 to 100".into());
    }

    let (seed, x, ek) = key_file(&key)?;
    let pair = ed25519_compact::KeyPair::from_seed(ed25519_compact::Seed::new(seed));
    let keys = ResponderPub::from_provisioned(x, &ek).ok_or("the key file's node keys do not decode")?;
    let mut entropy = OsEntropy::open()?;
    entropy.health_check().map_err(|_| "the operating system's random numbers failed")?;
    plan.seed = u64::from_le_bytes(entropy.fill_32().map_err(|_| "no random numbers")?[..8].try_into().unwrap_or([0; 8]));
    let mut link = Udp::open(node)?;
    let mut device = Device::new(&pair, &keys);
    println!("PLAN {} bytes in chunks of {} kB, {} blocks a command, object {:#x} in namespace {}", plan.blocks * BLOCK as u64, chunk_kb, plan.window, plan.object, plan.namespace);
    for n in 1..=runs {
        if runs > 1 {
            println!("RUN {n} of {runs}");
        }
        // Every run but the last leaves its object, and the next writes over that generation.
        plan.delete = !keep && n == runs;
        let r = run(&mut device, &mut link, &mut entropy, &plan)?;
        plan.base = r.generation;
        println!("SESSION open after {} ms ({} in all)", r.connect_ms, r.sessions);
        phase("UP", &r.up, r.bytes);
        phase("DOWN", &r.down, r.bytes);
        println!("OBJECT generation {}, every byte came back, {}", r.generation, if r.deleted { "deleted" } else { "kept" });
        println!("LINK {} datagrams out ({} bytes), {} in ({} bytes); {} commands sent again, {} handshakes unanswered", r.sent, r.sent_bytes, r.received, r.received_bytes, r.again, r.silent);
        println!("PATH round trip {}, window {} parts", r.round_trip_ms.map_or("not timed".into(), |m| format!("{m} ms")), r.window_parts);
    }
    Ok(())
}

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    match main_inner(&argv) {
        Ok(()) => println!("RESULT ok"),
        Err(e) => {
            eprintln!("hsp-measure: {e}");
            println!("RESULT failed");
            std::process::exit(1);
        }
    }
}
