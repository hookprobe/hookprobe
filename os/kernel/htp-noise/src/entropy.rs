// SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0
//! The fail-closed entropy interface (moved from the kernel's `entropy.rs`, 2026-12-17): the handshake draws every
//! ephemeral through it, and the kernel implements it over the hardware TRNG.

/// Why entropy could not be produced. Both are terminal (fail-closed) — there is
/// deliberately NO variant that means "used a fallback".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntropyError {
    /// The hardware TRNG is absent, not ready, or stopped yielding words.
    Unavailable,
    /// The TRNG yielded words but failed the startup health check (e.g. stuck
    /// output). A working-but-biased source is refused, not de-biased-and-trusted.
    HealthCheckFailed,
}

/// An entropy source. Object-safe on purpose so the production ephemeral path can
/// take `&mut dyn EntropySource` — one code path, no seeded monomorphization to
/// slip in. Every method fails closed; none can silently substitute weak bytes.
pub trait EntropySource {
    /// Fill `out` with cryptographic-quality random bytes, or fail closed.
    fn fill(&mut self, out: &mut [u8]) -> Result<(), EntropyError>;

    /// Convenience: a fresh 32-byte secret (an ephemeral scalar / KEM seed).
    fn fill_32(&mut self) -> Result<[u8; 32], EntropyError> {
        let mut b = [0u8; 32];
        self.fill(&mut b)?;
        Ok(b)
    }

    /// Startup health check (called by `boot_health_assert`). Default: draw a
    /// window of raw words and reject an unavailable or stuck source.
    fn health_check(&mut self) -> Result<(), EntropyError>;
}
