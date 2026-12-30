//! Against a real `/dev/tpmrm0` (hardware, firmware or virtual TPM). Linux only and `#[ignore]`d.
//!
//! ```text
//! cargo test -p tpmkit --features tpmrm --test tpmrm_real_device -- --ignored --nocapture
//! ```
//!
//! It sends one read-only command, `TPM2_GetCapability` for the manufacturer property, and needs permission to open
//! the device. A device that cannot be opened **fails** the test. It does not exercise slot release.
#![cfg(target_os = "linux")]

use tpmkit::commands::{CommandLimits, get_capability};
use tpmkit::constants::{Capability, Property};
use tpmkit::tpmrm::{MAX_MESSAGE, TpmrmTransport};

#[test]
#[ignore = "needs a Linux TPM resource manager device"]
fn get_capability_answers_through_the_resource_manager() {
    let mut t = TpmrmTransport::open().expect("open /dev/tpmrm0; nothing was tested");
    let mut command = [0u8; 64];
    let mut response = [0u8; MAX_MESSAGE];
    let reply = get_capability(
        &mut t,
        &mut command,
        &mut response,
        Capability::TPM_PROPERTIES,
        Property::MANUFACTURER.raw(),
        1,
        &CommandLimits::unbounded(),
    )
    .expect("GetCapability");
    assert_eq!(reply.capability, Capability::TPM_PROPERTIES);
}
