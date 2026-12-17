//! HOST entropy shim for the responder-sim.
//!
//! The handshake draws its ephemerals through `htp_noise::entropy::EntropySource` (the kernel's fail-closed
//! TRNG abstraction, shared via the htp-noise crate); here it is backed by the OS CSPRNG (getrandom).

// The trait and error are the kernel's own, from the shared crate htp-noise (#1815): one definition.
pub use htp_noise::entropy::{EntropyError, EntropySource};

/// The host CSPRNG leaf. This is a SIMULATOR — using getrandom is correct here (the metal
/// device uses its real fail-closed BCM2712 RNG200; only the on-device path must be TRNG).
pub struct OsEntropy;

impl EntropySource for OsEntropy {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError> {
        getrandom::getrandom(out).map_err(|_| EntropyError::Unavailable)
    }
    fn health_check(&mut self) -> Result<(), EntropyError> {
        Ok(())
    }
}
