//! Host stand-in for the `devpolicy` items that `ownerjournal::selftest` and `newdev_rows` name (the fuzz targets do not
//! run them; this only lets the SAME journal source compile). The kernel's real `devpolicy.rs` is not fuzzed here.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Pol {
    Full = 0,
    InternetOnly = 1,
    LanOnly = 2,
    Quarantine = 3,
}
pub fn load_text(_: &[u8]) -> u32 {
    0
}
pub fn policy_of(_: &[u8; 6]) -> Pol {
    Pol::Full
}
/// D-01 (#3118): why a device has its policy.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Basis {
    Default = 0,
    Signed = 1,
    OwnerRule = 2,
    NewDevice = 3,
}
pub fn policy_basis(_: &[u8; 6]) -> (Pol, Basis) {
    (Pol::Full, Basis::Default)
}
