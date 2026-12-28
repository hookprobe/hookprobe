#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// Frames of spectra through the whole path to events (os/rf/spectrum-ingest, with burst-extract, burst-sorter, the two
// detectors of hoppers and steady-detector inside it): whatever levels a band holds, at whatever times a front end
// states. rf_fuzz::frames_of says how bytes are read as frames; what must hold is stated on rf_fuzz::spectra.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| rf_fuzz::spectra(data));
