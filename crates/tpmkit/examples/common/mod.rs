//! What the examples share: the driver and the test cryptography.
//!
//! **Nothing here has been run against a TPM or a simulator.** The `Crypto` used is the hand-written, SHA-256 only,
//! non constant time one of the test suite, whose `random` is a counter. **Never use it outside a test**: implement
//! `tpmkit::crypto::Crypto` over a library you trust.

#![allow(dead_code)] // each example uses a part

#[path = "../../tests/support/mod.rs"]
mod support;

pub use support::TestCrypto;

use tpmkit::crypto::Crypto;
use tpmkit::operation::{Completed, Operation};
use tpmkit::transport::Transport;

/// The error of an example. `RunError` and `Failure` implement neither `Display` nor `Error`, so they go through
/// `Debug`.
pub type ExampleError = Box<dyn std::error::Error>;

/// Run one operation to its end over `transport`.
pub fn drive<T, O>(
    transport: &mut T,
    crypto: &mut dyn Crypto,
    operation: &mut O,
) -> Result<Completed<O::Output>, ExampleError>
where
    T: Transport + ?Sized,
    O: Operation,
{
    let done =
        tpmkit::operation::drive(transport, crypto, operation).map_err(|e| format!("{e:?}"))?;
    // A flush that fails after a success is reported here and nowhere else.
    if !done.cleanup.left_behind.is_empty() {
        eprintln!("left in the TPM: {:?}", done.cleanup.left_behind);
    }
    Ok(done)
}
