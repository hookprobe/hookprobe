// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Counts the position broadcasts of ships, aircraft and drones in a recording:
//!
//! ```text
//! cargo run --release -p capture-replay --example broadcasts -- <file> \
//!     --format u8|i8|i16le|f32le --rate <samples per second> --centre <Hz> [--correct]
//! ```
//!
//! Tuned to 162 000 000 Hz a recording holds both ship channels, tuned to
//! 1 090 000 000 Hz the aircraft, tuned to 868 300 000 Hz light aircraft and gliders. At 15 360 000 samples a second it is searched for the
//! DroneID broadcast of DJI aircraft, wherever it is tuned to. The file holds samples and nothing else, and what is
//! stated on the command line is believed. `--correct` reads the file twice and takes the
//! receiver's offset and the difference between its branches out the second time.
//!
//! **Counts only.** No address, no number and no place is printed: those can lead to a
//! person. A host tool for the bench. It writes nothing and sends nothing.

use capture_replay::broadcasts::{DroneIds, Listener};
use capture_replay::{Capture, Format, Replay, Settings};
use std::io::Read;

fn stop(why: &str) -> ! {
    eprintln!("{why}");
    eprintln!("usage: broadcasts <file> --format u8|i8|i16le|f32le --rate <Hz> --centre <Hz> [--correct]");
    std::process::exit(2);
}

fn read_through(path: &str, mut each: impl FnMut(&[u8])) {
    let mut file = std::fs::File::open(path).unwrap_or_else(|e| stop(&format!("{path}: {e}")));
    let mut buffer = vec![0u8; 1 << 20];
    loop {
        match file.read(&mut buffer) {
            Ok(0) => return,
            Ok(n) => each(&buffer[..n]),
            Err(e) => stop(&format!("{path}: {e}")),
        }
    }
}

fn main() {
    let (mut path, mut format, mut rate, mut centre, mut correct) = (None, None, None, None, false);
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--format" => format = it.next().and_then(|v| Format::from_name(&v)),
            "--rate" => rate = it.next().and_then(|v| v.parse::<u32>().ok()),
            "--centre" => centre = it.next().and_then(|v| v.parse::<u64>().ok()),
            "--correct" => correct = true,
            other if !other.starts_with("--") && path.is_none() => path = Some(other.to_string()),
            other => stop(&format!("{other} is not understood")),
        }
    }
    let (Some(path), Some(format), Some(sample_rate_hz), Some(centre_hz)) = (path, format, rate, centre) else { stop("a file, --format, --rate and --centre are needed") };
    let capture = Capture { format, centre_hz, sample_rate_hz, start_us: 0 };
    let correction = correct.then(|| {
        let settings = Settings::new::<256>(capture, 0).unwrap_or_else(|e| stop(&format!("this recording cannot be set up: {e:?}")));
        let mut first = Box::new(Replay::<256, 256>::new(settings).unwrap_or_else(|e| stop(&format!("this recording cannot be set up: {e:?}"))));
        read_through(&path, |bytes| first.push_bytes(bytes, |_| {}));
        first.finish(|_| {}).correction().unwrap_or_else(|| stop("no correction can be stated for this recording"))
    });
    if let Some(drones) = DroneIds::new(capture, correction) {
        let mut drones = Box::new(drones);
        read_through(&path, |bytes| drones.push_bytes(bytes, |_| {}));
        drones.finish(|_| {});
        let c = drones.counts();
        println!("looked for: DroneID");
        println!("samples: {} ({} ms), {} components not a number, {} bytes left over", c.samples, c.samples * 1_000 / sample_rate_hz as u64, c.not_numbers, drones.trailing_bytes());
        println!("drones: {} bursts, {} position reports, {} other frames", c.bursts, c.positions, c.other);
        return;
    }
    let Some(listener) = Listener::new(capture, correction) else {
        stop("none of the services can be read: 1090 MHz needs 1 MHz to either side in the band and an even number of million samples a second; 161.975 and 162.025 MHz need a sample rate that a multiple of 9600 from 38400 to 192000 divides; 868.2 and 868.4 MHz need 100 kHz to either side and a sample rate that a multiple of 200000 from 400000 to 2000000 divides");
    };
    let mut listener = Box::new(listener);
    let (aircraft, ships) = listener.hears();
    println!("looked for: aircraft {aircraft}, ships at 161.975 MHz {}, ships at 162.025 MHz {}", ships[0], ships[1]);
    println!("looked for: light aircraft at 868.2 MHz {}, at 868.4 MHz {}", listener.hears_light()[0], listener.hears_light()[1]);
    read_through(&path, |bytes| listener.push_bytes(bytes, |_| {}));
    let c = listener.counts();
    println!("samples: {} ({} ms), {} components not a number, {} bytes left over", c.samples, c.samples * 1_000 / sample_rate_hz as u64, c.not_numbers, listener.trailing_bytes());
    println!("aircraft: {} position reports, {} velocity reports, {} other frames", c.aircraft_positions, c.aircraft_velocities, c.aircraft_other);
    println!("ships: {} and {} position reports, {} and {} other messages of that length", c.ship_positions[0], c.ship_positions[1], c.ship_other[0], c.ship_other[1]);
    println!("light aircraft: {} and {} position reports, {} and {} other packets of that length", c.light_positions[0], c.light_positions[1], c.light_other[0], c.light_other[1]);
}
