#![no_main]
// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
// The bytes of a recording of complex samples, in each of four formats, through the reader (os/rf/capture-replay) and
// the transform (os/rf/iq-spectrum) into the pipeline. rf_fuzz::iq_settings says how the first byte sets the
// recording up; what must hold is stated on rf_fuzz::iq_samples.
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| rf_fuzz::iq_samples(data));
