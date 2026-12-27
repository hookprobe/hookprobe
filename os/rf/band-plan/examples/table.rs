// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! Prints the two tables of `docs/hardware/RF_FREQUENCY_COVERAGE.md` that are this
//! crate's data, so the page is written from the table and not beside it.
//!
//! ```sh
//! cargo run -p band-plan --example table
//! ```

fn main() {
    println!("| Band | For | Tier | One device's duty-cycle limit | Read at |");
    println!("|---|---|---|---|---|");
    for band in band_plan::BANDS {
        println!("{band}");
    }
    println!();
    println!("| Frequency | For | Tier | Read at |");
    println!("|---|---|---|---|");
    for centre in band_plan::CENTRES {
        println!("{centre}");
    }
}
