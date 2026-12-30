//! A TPM 2.0 protocol library: command and response marshalling, handles, sessions and authorization; no I/O unless a transport feature is on
//!
//! `no_std` with `alloc` (owner decision D2). Every error type implements `core::error::Error`, with or without the
//! default `std` feature, which by itself adds nothing at present.
//!
//! The transports are features, none on by default: `tis` (the FIFO and CRB register interfaces, `no_std`), `tpmrm`
//! (the Linux resource-managed device) and `sim` (a simulator's TCP sockets). The last two need `std`.

#![no_std]

extern crate alloc;
#[cfg(any(feature = "sim", feature = "tpmrm"))]
extern crate std;

pub mod asym_extra;
pub mod attest;
pub mod attest_extra;
pub mod auth;
pub mod commands;
pub mod constants;
pub mod context;
pub mod credential;
pub mod crypto;
pub mod framing;
pub mod handles;
pub mod hierarchy;
pub mod keys;
pub mod marshal;
pub mod nv;
pub mod object;
pub mod object_extra;
pub mod operate;
pub mod operation;
pub mod pcr;
pub mod platform;
pub mod policy;
pub mod policy_assert;
pub mod policy_state;
pub mod secret;
pub mod session;
#[cfg(feature = "sim")]
pub mod sim;
pub mod structs;
pub mod symmetric;
#[cfg(feature = "tis")]
pub mod tis;
#[cfg(feature = "tpmrm")]
pub mod tpmrm;
pub mod transport;
pub mod utility;

/// The name of this crate, as Cargo knows it.
#[must_use]
pub const fn name() -> &'static str {
    env!("CARGO_PKG_NAME")
}

#[cfg(test)]
mod tests {
    #[test]
    fn name_is_the_package_name() {
        assert_eq!(super::name(), "tpmkit");
    }
}
