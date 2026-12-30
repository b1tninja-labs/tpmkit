//! Ask a TPM for its manufacturer through the Linux resource manager, `/dev/tpmrm0`.
//!
//! It builds on every platform and opens a device only when run on Linux. **It has not been run against a TPM.**
//! Any operation or command of `tpmkit` takes the same transport.

use tpmkit::commands::{CommandLimits, get_capability};
use tpmkit::constants::{Capability, Property};
use tpmkit::tpmrm::MAX_MESSAGE;
use tpmkit::transport::Transport;

/// One `TPM2_GetCapability`, over any transport.
fn manufacturer<T: Transport>(transport: &mut T) -> Result<(), Box<dyn std::error::Error>>
where
    T::Error: 'static,
{
    let mut command = [0; 64];
    let mut response = [0; MAX_MESSAGE];
    let reply = get_capability(
        transport,
        &mut command,
        &mut response,
        Capability::TPM_PROPERTIES,
        Property::MANUFACTURER.raw(),
        1,
        &CommandLimits::unbounded(),
    )?;
    println!("{reply:?}");
    Ok(())
}

#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut transport = tpmkit::tpmrm::TpmrmTransport::open()?;
    manufacturer(&mut transport)?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() {
    // Keeps the function compiled here too.
    let mut transport = tpmkit::transport::ScriptedTransport::new();
    if let Err(e) = manufacturer(&mut transport) {
        println!("/dev/tpmrm0 exists on Linux only ({e})");
    }
}
